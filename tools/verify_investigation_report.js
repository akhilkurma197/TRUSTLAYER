#!/usr/bin/env node
/**
 * Verify a Trust Layer AI investigation report export offline.
 * Usage: node tools/verify_investigation_report.js <report.json> [--expect-key-fingerprint=<hex>]
 * Checks the Ed25519 signature, the payload hash and the evidence hash chain.
 * A valid signature proves the report was not altered after signing by the holder of the
 * key; compare the key fingerprint with the one your Trust Layer installation publishes.
 */
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { verifySignedReport } from '../core/investigator/evidence_chain.js';

const file = process.argv[2];
if (!file) { console.error('Usage: node tools/verify_investigation_report.js <report.json>'); process.exit(2); }
const expected = process.argv.find(a => a.startsWith('--expect-key-fingerprint='))?.split('=')[1];
const signed = JSON.parse(fs.readFileSync(file, 'utf8'));
if (!signed?.integrity) { console.error('The file has no integrity block (the report was not signed).'); process.exit(1); }
const result = verifySignedReport(signed);
const fingerprint = createHash('sha256').update(signed.integrity.publicKeyPem).digest('hex').slice(0, 32);
const keyOk = !expected || expected === fingerprint;
console.log(JSON.stringify({ investigationId: signed.report?.investigationId, ...result, keyFingerprint: fingerprint, keyMatchesExpected: expected ? keyOk : 'not checked' }, null, 2));
process.exit(result.signatureValid && result.payloadHashMatches && result.chain?.valid && keyOk ? 0 : 1);
