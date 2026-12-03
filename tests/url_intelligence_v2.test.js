import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  CanonicalUrlParser,
  URLFeatureExtractor,
  URLRuleEngine,
  MLInferenceEngine,
  ReputationAdapter,
  URLDecisionEngine,
  URL_DECISION_STATE,
  redactSensitiveUrlTokens
} from '../core/url/index.js';
import { splitDomainGroups, assertSplitIntegrity } from '../ml/candidate/candidate_training_pipeline.js';
import { InvestigationOrchestrator } from '../core/orchestrator/orchestrator.js';
import { QRGuardian } from '../core/qr_guardian.js';

describe('Milestone 6 — URL Intelligence v2 Validation Suite', () => {
  describe('1. Adversarial URL parsing & normalization', () => {
    it('rejects dangerous schemes (javascript:, data:, file:)', () => {
      for (const dangerous of [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'file:///etc/passwd',
        'vbscript:msgbox(1)'
      ]) {
        const parsed = CanonicalUrlParser.parse(dangerous);
        assert.equal(parsed.isValid, false, `Expected ${dangerous} to be rejected`);
        assert.match(parsed.error, /Dangerous|non-navigable/i);
      }
    });

    it('rejects empty, null, or malformed inputs safely without throwing', () => {
      for (const bad of ['', null, undefined, '   ', 'http://', 'https://[invalid-ipv6']) {
        const parsed = CanonicalUrlParser.parse(bad);
        assert.equal(parsed.isValid, false);
        assert.ok(parsed.error);
      }
    });

    it('detects nested encoding (%252f) and null-byte obfuscation (%00)', () => {
      const parsed = CanonicalUrlParser.parse('https://example.com/login%252fredirect%00.html');
      assert.equal(parsed.isValid, true);
      assert.equal(parsed.encoding.hasNestedEncoding, true);
      assert.equal(parsed.encoding.hasNullByte, true);
    });

    it('detects userinfo credential injection (@) and redacts sensitive tokens', () => {
      const raw = 'http://admin:supersecret@evil.ru/login?token=abc12345&next=home';
      const parsed = CanonicalUrlParser.parse(raw);
      assert.equal(parsed.isValid, true);
      assert.equal(parsed.userinfo.containsAtSymbol, true);
      assert.equal(parsed.userinfo.hasUserinfo, true);
      assert.ok(parsed.userinfo.password);

      const redacted = redactSensitiveUrlTokens(raw);
      assert.ok(!redacted.includes('supersecret'), 'Password must be redacted');
      assert.ok(!redacted.includes('abc12345'), 'Token query param must be redacted');
      assert.ok(redacted.includes('next=home'), 'Non-sensitive query param should remain');
    });

    it('detects standard, integer, hex, and IPv6 IP-address hosts', () => {
      const ipv4 = CanonicalUrlParser.parse('http://192.168.1.10/login');
      assert.equal(ipv4.isValid, true);
      assert.equal(ipv4.isIp, true);
      assert.equal(ipv4.ipInfo.ipType, 'IPV4_STANDARD');

      const intIp = CanonicalUrlParser.parse('http://3232235786/login');
      assert.equal(intIp.isValid, true);
      assert.equal(intIp.isIp, true);
      assert.ok(intIp.ipInfo.ipType);

      const hexIp = CanonicalUrlParser.parse('http://0x7f.0.0.1/login');
      assert.equal(hexIp.isValid, true);
      assert.equal(hexIp.isIp, true);

      const ipv6 = CanonicalUrlParser.parse('http://[2001:db8::1]/login');
      assert.equal(ipv6.isValid, true);
      assert.equal(ipv6.isIp, true);
      assert.equal(ipv6.ipInfo.ipType, 'IPV6');
    });

    it('normalizes bare domains without scheme and resolves PSL anatomy', () => {
      const bare = CanonicalUrlParser.parse('accounts.google.com/ServiceLogin');
      assert.equal(bare.isValid, true);
      assert.equal(bare.protocol, 'https:');
      assert.equal(bare.registrableDomain, 'google.com');
      assert.deepEqual(bare.subdomains, ['accounts']);
    });
  });

  describe('2. Homoglyph, Punycode, and Brand Impersonation', () => {
    it('detects Cyrillic confusable characters in hostname', () => {
      // Cyrillic small letter er (\u0440) spoofing 'r' in paypal -> 'pay\u0440al.com'
      const spoofed = 'https://pay\u0440al.com/signin';
      const extracted = URLFeatureExtractor.extract(spoofed);
      assert.equal(extracted.extractionStatus, 'SUCCESS');
      assert.ok(
        extracted.parsed.isPunycode ||
        extracted.parsed.homoglyphs.hasHomoglyphs ||
        extracted.parsed.homoglyphs.hasMixedScript
      );

      const rules = URLRuleEngine.evaluate(extracted.parsed, extracted.features);
      assert.ok(
        rules.rulesTriggered.some(r => r.ruleId === 'URL-RULE-003'),
        'Expected HOMOGLYPH_PUNYCODE_CONFUSABLE rule to trigger'
      );
    });

    it('detects xn-- punycode domains', () => {
      const punyUrl = 'https://xn--pypal-4ve.com/login';
      const parsed = CanonicalUrlParser.parse(punyUrl);
      assert.equal(parsed.isValid, true);
      assert.equal(parsed.isPunycode, true);

      const decision = URLDecisionEngine.evaluateUrl({ targetUrl: punyUrl });
      assert.equal(decision.decision, URL_DECISION_STATE.HIGH_RISK);
    });

    it('detects misleading brand subdomains while sparing official apex domain', () => {
      const impersonation = URLDecisionEngine.evaluateUrl({
        targetUrl: 'https://paypal.login.evil-domain.com/verify'
      });
      assert.equal(impersonation.decision, URL_DECISION_STATE.HIGH_RISK);
      assert.ok(
        impersonation.rules.rulesTriggered.some(r => r.ruleId === 'URL-RULE-002'),
        'Expected BRAND_IMPERSONATION_OR_MISMATCH rule to trigger'
      );

      const official = URLDecisionEngine.evaluateUrl({
        targetUrl: 'https://www.paypal.com/signin'
      });
      assert.equal(official.decision, URL_DECISION_STATE.LOW_CONCERN);
    });
  });

  describe('3. ML inference & model/feature version compatibility', () => {
    it('extracts 28-D feature vector matching SCHEMA and predicts on phishing URL', () => {
      const url = 'http://hdfc-netbanking-verify.xyz/login.php?verify=1';
      const extracted = URLFeatureExtractor.extract(url);
      assert.equal(extracted.extractionStatus, 'SUCCESS');
      assert.equal(extracted.featureVector.length, URLFeatureExtractor.SCHEMA.length);
      assert.equal(extracted.schemaVersion, 'url_features_v1.0');

      const ml = MLInferenceEngine.predict(extracted);
      assert.equal(ml.status, 'SUCCESS');
      assert.equal(ml.prediction, 'PHISHING');
      assert.ok(ml.probabilityPhishing > 0.8);
      assert.ok(ml.modelVersion);
      assert.ok(Array.isArray(ml.topContributingFeatures));
    });

    it('returns abstention (UNCERTAIN) on extraction failure and exposes candidate policy metadata', () => {
      const meta = MLInferenceEngine.getActiveModelMetadata(true);
      assert.ok(meta.schemaVersion);
      assert.ok(meta.decisionPolicy);
      const errRes = MLInferenceEngine.predict('javascript:alert(1)');
      assert.equal(errRes.prediction, 'UNCERTAIN');
      assert.equal(errRes.abstain, true);
    });
  });

  describe('4. Domain-disjoint evaluation leakage check', () => {
    it('guarantees zero domain overlap across train/calibration/validation/test partitions', () => {
      const syntheticRows = [];
      for (let i = 0; i < 40; i++) {
        const domain = `example-${i}.com`;
        const label = i % 2;
        syntheticRows.push({
          url: `https://${domain}/a`,
          domain,
          label,
          nearDuplicateGroupId: `nd-${i}-a`,
          exactUrlHash: `hash-${i}-a`
        });
        syntheticRows.push({
          url: `https://${domain}/b`,
          domain,
          label,
          nearDuplicateGroupId: `nd-${i}-b`,
          exactUrlHash: `hash-${i}-b`
        });
      }
      const split = splitDomainGroups(syntheticRows);
      const partitions = { train: [], calibration: [], validation: [], test: [] };
      for (const row of syntheticRows) {
        const part = split.assignment.get(row.domain);
        assert.ok(partitions[part], `Unexpected partition ${part}`);
        partitions[part].push(row);
      }
      const integrity = assertSplitIntegrity(partitions);
      assert.equal(integrity.domainOverlap, 0);
      assert.equal(integrity.nearDuplicateGroupOverlap, 0);
      assert.equal(integrity.exactUrlOverlap, 0);
    });
  });

  describe('5. Decision calibration/abstention & FP regression on legitimate URLs', () => {
    it('never flags major legitimate URLs as HIGH_RISK', () => {
      for (const legit of [
        'https://www.google.com/search?q=security',
        'https://github.com/nodejs/node',
        'https://www.amazon.com/dp/B08N5WRWNW',
        'https://developer.mozilla.org/en-US/docs/Web/API/URL'
      ]) {
        const assessment = URLDecisionEngine.evaluateUrl({ targetUrl: legit });
        assert.ok(
          assessment.decision === URL_DECISION_STATE.LOW_CONCERN ||
          assessment.decision === URL_DECISION_STATE.CAUTION,
          `False positive HIGH_RISK on ${legit}: got ${assessment.decision}`
        );
        assert.notEqual(assessment.decision, URL_DECISION_STATE.HIGH_RISK);
      }
    });

    it('returns ANALYSIS_FAILED for unparseable/dangerous schemes and NOT_OBSERVED for unknown reputation', () => {
      const failed = URLDecisionEngine.evaluateUrl({ targetUrl: 'javascript:void(0)' });
      assert.equal(failed.decision, URL_DECISION_STATE.ANALYSIS_FAILED);

      const rep = ReputationAdapter.checkReputation({
        hostname: 'totally-unknown-domain-12345.com',
        registrableDomain: 'totally-unknown-domain-12345.com'
      });
      assert.equal(rep.status, 'NOT_OBSERVED');
    });
  });

  describe('6. Quick Protection & QR Guardian regression', () => {
    it('InvestigationOrchestrator.quickProtect() returns canonical urlAssessment', async () => {
      const orchestrator = new InvestigationOrchestrator();
      const result = await orchestrator.quickProtect({
        targetUrl: 'http://paypal-secure-verify.xyz/login',
        targetType: 'URL'
      });
      assert.ok(result.urlAssessment, 'Expected urlAssessment on quickProtect result');
      assert.equal(result.urlAssessment.decision, URL_DECISION_STATE.HIGH_RISK);
      assert.ok(result.urlAssessment.redactedUrl);
    });

    it('QRGuardian.detectPayloadType() and normalizeUrl() remain intact', () => {
      assert.equal(QRGuardian.detectPayloadType('https://example.com/login'), 'URL');
      assert.equal(QRGuardian.detectPayloadType('upi://pay?pa=test@upi'), 'UPI_PAYMENT');
      assert.equal(QRGuardian.normalizeUrl('example.com/path'), 'https://example.com/path');
    });
  });
});
