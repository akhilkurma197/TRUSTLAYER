"""Fetch the URL-only columns of two public datasets into data/external/ (CC BY 4.0, attribute the authors).

PhreshPhish (huggingface.co/datasets/phreshphish/phreshphish): only url, label and date are read, with HTTP range
requests, so the page HTML (most of its 5.2 GB... per split) is never transferred. Its own train and test splits are
kept apart; the test split is later in time than the training split.
Mendeley "Web page phishing detection" (c2gw7fy2j4 v3, Hannousse & Yahiouche): kept as an independent check only.

URLs are stored as text. Nothing here, or anywhere in training, requests them.

  python ml/training/fetch_url_datasets.py
"""
import gzip, hashlib, io, json, os, sys, time
import requests
import pyarrow.parquet as pq

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, 'data', 'external')
HF = 'https://huggingface.co/datasets/phreshphish/phreshphish'
session = requests.Session()
session.headers['User-Agent'] = 'url-dataset-fetch/1.0'
transferred = 0


class RangeFile(io.RawIOBase):
    """A read-only remote file that fetches exactly the ranges asked for."""
    def __init__(self, url, size):
        self.url, self.size, self.pos = url, size, 0
    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else (self.pos + offset if whence == 1 else self.size + offset)
        return self.pos
    def read(self, n=-1):
        global transferred
        if n is None or n < 0: n = self.size - self.pos
        if n == 0 or self.pos >= self.size: return b''
        end = min(self.size, self.pos + n) - 1
        for attempt in range(5):
            try:
                r = session.get(self.url, headers={'Range': f'bytes={self.pos}-{end}'}, timeout=120)
                if r.status_code == 206:
                    data = r.content
                    break
                raise IOError(f'status {r.status_code}')
            except Exception:
                if attempt == 4: raise
                time.sleep(3 * (attempt + 1))
        transferred += len(data)
        if transferred > 600e6: raise SystemExit('transfer limit reached; stopping')
        self.pos += len(data)
        return data


def phreshphish(split):
    listing = session.get(f'{HF.replace("/datasets/", "/api/datasets/")}/tree/main/data', timeout=60).json()
    files = sorted((x['path'], x['size']) for x in listing if x['path'].startswith(f'data/{split}-'))
    target = os.path.join(OUT, f'phreshphish_{split}_urls.jsonl.gz')
    if os.path.exists(target):
        print('exists', target); return
    rows = 0
    with gzip.open(target + '.part', 'wt', encoding='utf-8') as out:
        for index, (path, size) in enumerate(files):
            parquet = pq.ParquetFile(RangeFile(f'{HF}/resolve/main/{path}', size))
            names = parquet.schema_arrow.names
            columns = [c for c in ('url', 'label', 'date') if c in names]
            for group in range(parquet.num_row_groups):
                table = parquet.read_row_group(group, columns=columns, use_threads=False)
                for row in table.to_pylist():
                    out.write(json.dumps({'url': row['url'], 'label': row['label'], 'date': str(row.get('date') or '')}) + '\n')
                    rows += 1
            print(f'{split} {index + 1}/{len(files)} rows={rows} transferred={transferred / 1e6:.0f}MB', flush=True)
    os.replace(target + '.part', target)


def mendeley():
    target = os.path.join(OUT, 'mendeley_c2gw7fy2j4_v3.csv')
    if os.path.exists(target):
        print('exists', target); return
    files = session.get('https://data.mendeley.com/public-api/datasets/c2gw7fy2j4/files?folder_id=root&version=3', timeout=60).json()
    chosen = next(f for f in files if f['filename'].lower().startswith('dataset_b') and f['filename'].lower().endswith('.csv'))
    details = chosen['content_details']
    data = session.get(details['download_url'], timeout=120).content
    digest = hashlib.sha256(data).hexdigest()
    if details.get('sha256_hash') and digest != details['sha256_hash']: raise SystemExit('checksum mismatch')
    with open(target, 'wb') as out: out.write(data)
    print('mendeley', chosen['filename'], len(data), digest)


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    mendeley()
    phreshphish('test')
    phreshphish('train')
    print(f'total transferred by range requests: {transferred / 1e6:.0f} MB')
