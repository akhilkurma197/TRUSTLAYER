/**
 * Trust Layer 2.0 — Tamper-evident investigator evidence ledger and signed reports.
 *
 * Each record is hash-chained (SHA-256 over canonical JSON including the previous
 * hash). A chain alone does not prove authenticity — anyone could rebuild it — so
 * exported reports are also signed with a local Ed25519 key kept in data/keys with
 * owner-only permissions. Verification needs only the public key in the report.
 * Limitation: if the local private key is compromised, signatures prove nothing.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const canonical = value => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).filter(k => value[k] !== undefined).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value ?? null);
};
const sha256 = text => createHash('sha256').update(text).digest('hex');

export class EvidenceLedger {
  constructor(investigationId) { this.investigationId = investigationId; this.records = []; this.head = sha256(`genesis:${investigationId}`); }

  append({ kind, title, epistemic, data = {}, experimentId = null, sourceEvidenceId = null }) {
    const record = { id: `IV-${String(this.records.length + 1).padStart(3, '0')}`, investigationId: this.investigationId, kind, title: String(title).slice(0, 200), epistemic,
      experimentId, sourceEvidenceId, data, recordedAt: Date.now(), prevHash: this.head };
    record.hash = sha256(canonical(record));
    this.head = record.hash;
    this.records.push(record);
    return record;
  }

  get(id) { return this.records.find(r => r.id === id) || null; }
}

export function verifyChain(records, investigationId) {
  let prev = sha256(`genesis:${investigationId}`);
  for (const record of records) {
    const { hash, ...rest } = record;
    if (rest.prevHash !== prev || sha256(canonical(rest)) !== hash) return { valid: false, brokenAt: record.id };
    prev = hash;
  }
  return { valid: true, head: prev, length: records.length };
}

export function loadSigningKey(directory = process.env.TRUSTLAYER_KEY_DIR || path.resolve('data', 'keys')) {
  const file = path.join(directory, 'report_signing_ed25519.pem');
  try { return createPrivateKey(fs.readFileSync(file, 'utf8')); }
  catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const { privateKey } = generateKeyPairSync('ed25519');
    fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
    return privateKey;
  }
}

export function signReport(report, privateKey) {
  const payload = canonical(report);
  const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' });
  return { report, integrity: { algorithm: 'Ed25519', canonicalisation: 'sorted-key JSON (see core/investigator/evidence_chain.js canonical)', payloadSha256: sha256(payload),
    signature: sign(null, Buffer.from(payload), privateKey).toString('base64'), publicKeyPem, keyFingerprint: sha256(publicKeyPem).slice(0, 32),
    verification: 'Run: node tools/verify_investigation_report.js <report.json>' } };
}

export function verifySignedReport(signed) {
  try {
    const payload = canonical(signed.report);
    const signatureValid = verify(null, Buffer.from(payload), createPublicKey(signed.integrity.publicKeyPem), Buffer.from(signed.integrity.signature, 'base64'));
    const chain = verifyChain(signed.report.evidence || [], signed.report.investigationId);
    return { signatureValid, payloadHashMatches: sha256(payload) === signed.integrity.payloadSha256, chain };
  } catch (error) { return { signatureValid: false, error: String(error?.message || error) }; }
}
