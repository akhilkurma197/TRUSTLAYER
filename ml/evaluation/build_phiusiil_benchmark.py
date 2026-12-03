"""Build a provenance-preserving, exact-URL-deduplicated PhiUSIIL snapshot.

Uses only Python's standard library. Source CSV and pinned Public Suffix List
are treated as immutable inputs. Original URLs are intentionally retained in
the restricted evaluation dataset; reports must never print them raw.
"""
import csv
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK_DIR = ROOT / "data" / "benchmarks"
SOURCE_CSV = BENCHMARK_DIR / "phiusiil-uci-967-2024.csv"
PSL_FILE = BENCHMARK_DIR / "public_suffix_list.dat"
OUTPUT = BENCHMARK_DIR / "phiusiil_uci_967_2024.jsonl.gz"
MANIFEST = BENCHMARK_DIR / "phiusiil_uci_967_manifest.json"
SOURCE_SHA256 = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"
PSL_SHA256 = "027fe126522e646b2335c3d564750d7223f0994a1a460107ce4f3a40bd682310"
DATASET_VERSION = "UCI-967-last-updated-2024-05-12"
RETRIEVED_DATE = "2026-11-07"


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_public_suffix_list(path):
    exact, wildcard, exceptions = set(), set(), set()
    for line in path.read_text(encoding="utf-8").splitlines():
        rule = line.strip().lower()
        if not rule or rule.startswith("//"):
            continue
        if rule.startswith("!"):
            exceptions.add(rule[1:])
        elif rule.startswith("*."):
            wildcard.add(rule[2:])
        else:
            exact.add(rule)
    return exact, wildcard, exceptions


def registrable_domain(hostname, suffix_rules):
    hostname = hostname.rstrip(".").lower()
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return hostname
    if not hostname or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname) or ":" in hostname:
        return hostname

    exact, wildcard, exceptions = suffix_rules
    labels = hostname.split(".")
    suffix_length = 1  # PSL default rule
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        if candidate in exceptions:
            suffix_length = len(labels) - index - 1
            break
        if candidate in exact:
            suffix_length = max(suffix_length, len(labels) - index)
        if index > 0 and candidate in wildcard:
            suffix_length = max(suffix_length, len(labels) - index + 1)
    if len(labels) <= suffix_length:
        return hostname
    return ".".join(labels[-(suffix_length + 1):])


def normalized_source_row(url, source_label, source_domain, record_id, suffix_rules):
    parsed = urlsplit(url if "://" in url else "https://" + url)
    hostname = (parsed.hostname or "").lower()
    domain = registrable_domain(hostname, suffix_rules)
    # PhiUSIIL: 0 = phishing; 1 = legitimate. Trust Layer's classifier uses
    # 1 = phishing; 0 = legitimate.
    label = 1 if source_label == 0 else 0
    query_keys = sorted({key.lower() for key in re.findall(r"(?:\?|&)([^=&#]+)", parsed.query)})
    near_key = "\x1f".join((domain, parsed.path.casefold(), "&".join(query_keys)))
    return {
        "source": "UCI PhiUSIIL Phishing URL (Website)",
        "sourceDatasetId": "uci-967",
        "datasetVersion": DATASET_VERSION,
        "sourceRecordIds": [record_id],
        "collectedAt": None,
        "labelProvenance": "Dataset-level UCI PhiUSIIL label; no record-level source/adjudication timestamp supplied.",
        "sourceLabel": source_label,
        "label": label,
        "labelName": "PHISHING" if label == 1 else "LEGITIMATE",
        "originalUrl": url,
        "sourceDomain": source_domain,
        "domain": domain,
        "nearDuplicateGroupId": hashlib.sha256(near_key.encode("utf-8")).hexdigest()[:20],
        "exactDuplicateCount": 1,
        "exactLabelConflict": False,
    }


def build(output_path=OUTPUT, manifest_path=MANIFEST):
    global OUTPUT, MANIFEST
    OUTPUT = Path(output_path).resolve()
    MANIFEST = Path(manifest_path).resolve()
    for destination in (OUTPUT, MANIFEST):
        if not str(destination).startswith(str(ROOT) + os.sep):
            raise ValueError("Benchmark outputs must remain inside the repository.")
    for path in (SOURCE_CSV, PSL_FILE):
        if not path.is_file():
            raise FileNotFoundError(f"Required pinned source is missing: {path.relative_to(ROOT)}")
    if sha256_file(SOURCE_CSV) != SOURCE_SHA256:
        raise ValueError("UCI CSV hash differs from the reviewed source snapshot; refusing to build.")
    if sha256_file(PSL_FILE) != PSL_SHA256:
        raise ValueError("Public Suffix List hash differs from the reviewed snapshot; refusing to build.")
    if OUTPUT.exists() or MANIFEST.exists():
        raise FileExistsError("Benchmark output already exists; refusing to overwrite it.")

    suffix_rules = load_public_suffix_list(PSL_FILE)
    records_by_url_label = {}
    labels_by_url = defaultdict(set)
    label_counts = Counter()
    source_domain_labels = defaultdict(set)
    root_domain_labels = defaultdict(set)
    near_labels = defaultdict(set)
    near_count = Counter()
    source_domain_mismatch_rows = 0
    sensitive_url_rows = 0
    row_count = 0
    malformed_rows = 0

    with SOURCE_CSV.open("r", encoding="utf-8-sig", newline="", errors="strict") as source:
        reader = csv.DictReader(source)
        required = {"URL", "Domain", "label"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("UCI source schema is missing one or more required columns.")
        for row_count, row in enumerate(reader, start=1):
            url = (row.get("URL") or "").strip()
            source_domain = (row.get("Domain") or "").strip().lower()
            if not url or not source_domain or row.get("label") not in {"0", "1"}:
                malformed_rows += 1
                continue
            source_label = int(row["label"])
            record_id = f"uci-967-record-{row_count}"
            item = normalized_source_row(url, source_label, source_domain, record_id, suffix_rules)
            if not item["domain"]:
                malformed_rows += 1
                continue

            parsed = urlsplit(url if "://" in url else "https://" + url)
            hostname = (parsed.hostname or "").lower()
            if hostname != source_domain and not hostname.endswith("." + source_domain) and not source_domain.endswith("." + hostname):
                source_domain_mismatch_rows += 1
            if parsed.username or parsed.password or re.search(r"(?:token|secret|auth|session|pass|otp|api.?key|signature)", parsed.query, re.I):
                sensitive_url_rows += 1

            key = (url, source_label)
            existing = records_by_url_label.get(key)
            if existing:
                existing["sourceRecordIds"].append(record_id)
                existing["exactDuplicateCount"] += 1
            else:
                records_by_url_label[key] = item
            labels_by_url[url].add(source_label)
            label_counts[source_label] += 1
            source_domain_labels[source_domain].add(source_label)
            root_domain_labels[item["domain"]].add(item["label"])
            near_labels[item["nearDuplicateGroupId"]].add(item["label"])
            near_count[item["nearDuplicateGroupId"]] += 1

    conflicts = {url for url, labels in labels_by_url.items() if len(labels) > 1}
    for (url, _), item in records_by_url_label.items():
        item["exactLabelConflict"] = url in conflicts

    temp_output = OUTPUT.with_suffix(".jsonl.gz.part")
    try:
        with temp_output.open("xb") as raw_output:
            with gzip.GzipFile(fileobj=raw_output, mode="wb", filename="", mtime=0, compresslevel=9) as compressed:
                with io.TextIOWrapper(compressed, encoding="utf-8", newline="") as text_output:
                    for item in records_by_url_label.values():
                        text_output.write(json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
        temp_output.replace(OUTPUT)
    except Exception:
        temp_output.unlink(missing_ok=True)
        raise

    manifest = {
        "benchmark": "Trust Layer PhiUSIIL URL benchmark",
        "benchmarkVersion": "1.0.0",
        "source": {
            "name": "PhiUSIIL Phishing URL (Website)",
            "publisher": "UCI Machine Learning Repository",
            "datasetId": 967,
            "repositoryUrl": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
            "downloadUrl": "https://archive.ics.uci.edu/static/public/967/data.csv",
            "citation": "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website) [Dataset]. UCI Machine Learning Repository. DOI: 10.1016/j.cose.2023.103545.",
            "license": "CC BY 4.0",
            "datasetCreated": 2024,
            "sourceLastUpdated": "2024-05-12",
            "retrievedDate": RETRIEVED_DATE,
            "sourceSha256": SOURCE_SHA256,
            "sourceFile": SOURCE_CSV.relative_to(ROOT).as_posix(),
            "labelMapping": {"source0": "PHISHING", "source1": "LEGITIMATE", "trustLayer1": "PHISHING", "trustLayer0": "LEGITIMATE"},
            "labelProvenance": "UCI dataset-level class labels. UCI does not publish per-row source record origin, capture time, or individual adjudication evidence in this file."
        },
        "benchmarkFile": OUTPUT.relative_to(ROOT).as_posix(),
        "publicSuffixList": {
            "source": "https://publicsuffix.org/list/public_suffix_list.dat",
            "version": "2026-11-06_09-01-47_UTC",
            "license": "MPL-2.0",
            "sha256": PSL_SHA256,
            "file": PSL_FILE.relative_to(ROOT).as_posix()
        },
        "transformation": {
            "format": "gzip JSON Lines; one record per exact URL and source label",
            "sourceRecordId": "1-based data-record ordinal in the pinned UCI CSV; duplicates retain all source record IDs",
            "url": "Original source URL preserved exactly after CSV decoding and outer whitespace trimming; do not print raw in reports.",
            "domain": "Registrable domain computed from URL host using the pinned Public Suffix List; IP literals retained as hosts.",
            "features": "All UCI precomputed website/URL features are dropped; runtime features are recomputed from originalUrl.",
            "deduplication": "Exact URL + source-label duplicates are represented once with all sourceRecordIds and exactDuplicateCount. Exact URL rows with conflicting labels are retained separately and flagged; no conflicting labels are collapsed.",
            "nearDuplicates": "Near-duplicate groups use registrable domain + case-folded path + sorted query parameter names; query values are excluded from the fingerprint. These groups are never merged and remain in the same domain split.",
            "collectionTimestamp": "Unavailable per record; collectedAt is null. retrievedDate records the local source snapshot date only.",
            "sensitiveUrlHandling": "Original URLs, including any userinfo/query data in the source, are retained in the benchmark. Reports and console output contain no raw URLs or query values."
        },
        "quality": {
            "sourceRows": row_count,
            "sourceLabelCounts": {str(key): value for key, value in sorted(label_counts.items())},
            "deduplicatedRecords": len(records_by_url_label),
            "exactDuplicateRowsCollapsed": row_count - len(records_by_url_label) - malformed_rows,
            "exactUrlLabelConflictGroups": len(conflicts),
            "malformedRowsExcluded": malformed_rows,
            "uniqueSourceDomainValues": len(source_domain_labels),
            "sourceDomainValuesWithBothLabels": sum(len(values) > 1 for values in source_domain_labels.values()),
            "uniqueRegistrableDomains": len(root_domain_labels),
            "registrableDomainsWithBothLabels": sum(len(values) > 1 for values in root_domain_labels.values()),
            "rowsInMixedLabelRegistrableDomains": sum(len(item["sourceRecordIds"]) for item in records_by_url_label.values() if len(root_domain_labels[item["domain"]]) > 1),
            "nearDuplicateGroups": sum(count > 1 for count in near_count.values()),
            "nearDuplicateRowsBeyondFirst": sum(count - 1 for count in near_count.values() if count > 1),
            "nearDuplicateGroupsWithBothLabels": sum(len(values) > 1 for values in near_labels.values()),
            "sourceDomainHostMismatchRows": source_domain_mismatch_rows,
            "potentialSensitiveUrlRows": sensitive_url_rows
        },
        "limitations": [
            "The UCI source has one dataset-level provenance chain; record-level source and collection timestamps are unavailable.",
            "The source labels are dataset annotations, not independently re-adjudicated Trust Layer ground truth.",
            "A domain appearing with both labels is preserved as URL-level label heterogeneity and is not resolved by this builder."
        ]
    }
    manifest["benchmarkSha256"] = sha256_file(OUTPUT)
    temp_manifest = MANIFEST.with_suffix(".json.part")
    with temp_manifest.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(manifest, output, ensure_ascii=False, indent=2)
        output.write("\n")
    temp_manifest.replace(MANIFEST)
    print(json.dumps(manifest["quality"] | {
        "benchmarkRecords": len(records_by_url_label),
        "benchmarkSha256": manifest["benchmarkSha256"],
        "sourceSha256": SOURCE_SHA256,
        "manifest": MANIFEST.relative_to(ROOT).as_posix(),
        "benchmarkFile": OUTPUT.relative_to(ROOT).as_posix()
    }, indent=2))


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--out", default=OUTPUT, help="new JSONL gzip output path; existing paths are never overwritten")
        parser.add_argument("--manifest", default=MANIFEST, help="new source manifest path; existing paths are never overwritten")
        args = parser.parse_args()
        build(args.out, args.manifest)
    except Exception as error:  # report only errors, never source URL values
        print(f"Benchmark build failed: {error}", file=sys.stderr)
        raise
