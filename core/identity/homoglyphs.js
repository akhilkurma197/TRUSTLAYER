/**
 * Trust Layer — Homoglyphs, Confusables & IDN Engine
 * Detects Unicode homoglyph impersonation, Punycode, mixed scripts,
 * character substitution, and computes Damerau-Levenshtein typosquatting distances.
 */

// Confusable Unicode to Latin ASCII mapping table
const CONFUSABLE_MAP = new Map([
  // Cyrillic Lowercase
  ['\u0430', 'a'], // Cyrillic Small Letter A
  ['\u0441', 'c'], // Cyrillic Small Letter Es
  ['\u0435', 'e'], // Cyrillic Small Letter Ie
  ['\u043E', 'o'], // Cyrillic Small Letter O
  ['\u0440', 'p'], // Cyrillic Small Letter Er
  ['\u0455', 's'], // Cyrillic Small Letter Dze
  ['\u0445', 'x'], // Cyrillic Small Letter Ha
  ['\u0443', 'y'], // Cyrillic Small Letter U
  ['\u0456', 'i'], // Cyrillic Small Letter Byelorussian-Ukrainian I
  ['\u0458', 'j'], // Cyrillic Small Letter Je
  ['\u04BB', 'h'], // Cyrillic Small Letter Shha
  ['\u0501', 'd'], // Cyrillic Small Letter Komi De
  ['\u051B', 'q'], // Cyrillic Small Letter Qa
  ['\u051D', 'w'], // Cyrillic Small Letter We
  ['\u043F', 'n'], // Cyrillic Small Letter Pe (lookalike n in some fonts)
  ['\u0442', 't'], // Cyrillic Small Letter Te
  ['\u0433', 'r'], // Cyrillic Small Letter Ghe

  // Cyrillic Uppercase
  ['\u0410', 'A'],
  ['\u0412', 'B'],
  ['\u0421', 'C'],
  ['\u0415', 'E'],
  ['\u041D', 'H'],
  ['\u0406', 'I'],
  ['\u0408', 'J'],
  ['\u041A', 'K'],
  ['\u041C', 'M'],
  ['\u041E', 'O'],
  ['\u0420', 'P'],
  ['\u0405', 'S'],
  ['\u0422', 'T'],
  ['\u0425', 'X'],
  ['\u0423', 'Y'],

  // Greek Lowercase
  ['\u03B1', 'a'], // Alpha
  ['\u03B2', 'b'], // Beta
  ['\u03B5', 'e'], // Epsilon
  ['\u03B7', 'n'], // Eta
  ['\u03B9', 'i'], // Iota
  ['\u03BA', 'k'], // Kappa
  ['\u03BF', 'o'], // Omicron
  ['\u03C1', 'p'], // Rho
  ['\u03C4', 't'], // Tau
  ['\u03C5', 'u'], // Upsilon
  ['\u03C7', 'x'], // Chi

  // Greek Uppercase
  ['\u0391', 'A'],
  ['\u0392', 'B'],
  ['\u0395', 'E'],
  ['\u0397', 'H'],
  ['\u0399', 'I'],
  ['\u039A', 'K'],
  ['\u039C', 'M'],
  ['\u039D', 'N'],
  ['\u039F', 'O'],
  ['\u03A1', 'P'],
  ['\u03A4', 'T'],
  ['\u03A7', 'X'],
  ['\u03A5', 'Y'],
  ['\u0396', 'Z']
]);

// Common Leet / numeral substitutions
const NUMERAL_SUBSTITUTIONS = new Map([
  ['0', 'o'],
  ['1', 'l'],
  ['3', 'e'],
  ['4', 'a'],
  ['5', 's'],
  ['8', 'b']
]);

/**
 * Identify script category for a given character.
 */
function getCharScript(char) {
  const code = char.codePointAt(0);
  if (code >= 0x0041 && code <= 0x007A || code >= 0x0030 && code <= 0x0039 || code === 0x002D || code === 0x002E) {
    return 'Latin';
  }
  if (code >= 0x0400 && code <= 0x04FF || code >= 0x0500 && code <= 0x052F) {
    return 'Cyrillic';
  }
  if (code >= 0x0370 && code <= 0x03FF || code >= 0x1F00 && code <= 0x1FFF) {
    return 'Greek';
  }
  if (code >= 0x0590 && code <= 0x05FF) return 'Hebrew';
  if (code >= 0x0600 && code <= 0x06FF) return 'Arabic';
  if (code >= 0x4E00 && code <= 0x9FFF) return 'Han';
  if (code >= 0x3040 && code <= 0x309F) return 'Hiragana';
  if (code >= 0x30A0 && code <= 0x30FF) return 'Katakana';
  return 'Other';
}

/**
 * Standard Punycode Decoder (RFC 3492 implementation without external dependencies)
 */
function decodePunycodeLabel(input) {
  if (!input.startsWith('xn--')) return input;
  const str = input.slice(4);

  const base = 36;
  const tmin = 1;
  const tmax = 26;
  const skew = 38;
  const damp = 700;
  const initialBias = 72;
  const initialN = 128;
  const delimiter = '-';

  const output = [];
  let n = initialN;
  let i = 0;
  let bias = initialBias;

  const basicLength = str.lastIndexOf(delimiter);
  if (basicLength > 0) {
    for (let j = 0; j < basicLength; ++j) {
      const code = str.charCodeAt(j);
      if (code >= 0x80) throw new RangeError('Illegal input >= 0x80');
      output.push(String.fromCharCode(code));
    }
  }

  let inIdx = basicLength > 0 ? basicLength + 1 : 0;

  function adapt(delta, numPoints, firstTime) {
    let k = 0;
    delta = firstTime ? Math.floor(delta / damp) : Math.floor(delta / 2);
    delta += Math.floor(delta / numPoints);
    while (delta > Math.floor(((base - tmin) * tmax) / 2)) {
      delta = Math.floor(delta / (base - tmin));
      k += base;
    }
    return k + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
  }

  function decodeDigit(cp) {
    if (cp - 48 < 10) return cp - 22;
    if (cp - 65 < 26) return cp - 65;
    if (cp - 97 < 26) return cp - 97;
    return base;
  }

  while (inIdx < str.length) {
    const oldi = i;
    let w = 1;
    let k = base;

    for (;;) {
      if (inIdx >= str.length) throw new RangeError('Punycode string truncated');
      const digit = decodeDigit(str.charCodeAt(inIdx++));
      if (digit >= base) throw new RangeError('Invalid digit');
      if (digit > Math.floor((0x7fffffff - i) / w)) throw new RangeError('Integer overflow');
      i += digit * w;
      const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (digit < t) break;
      if (w > Math.floor(0x7fffffff / (base - t))) throw new RangeError('Integer overflow');
      w *= base - t;
      k += base;
    }

    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    if (Math.floor(i / outLen) > 0x7fffffff - n) throw new RangeError('Integer overflow');
    n += Math.floor(i / outLen);
    i %= outLen;

    output.splice(i, 0, String.fromCodePoint(n));
    i++;
  }

  return output.join('');
}

/**
 * Decode full hostname from Punycode if applicable.
 */
export function decodePunycodeHostname(hostname) {
  if (!hostname || typeof hostname !== 'string') return '';
  const labels = hostname.split('.');
  return labels.map(label => {
    if (label.toLowerCase().startsWith('xn--')) {
      try {
        return decodePunycodeLabel(label.toLowerCase());
      } catch {
        return label;
      }
    }
    return label;
  }).join('.');
}

/**
 * Full Homoglyph, Punycode, and Lookalike Analysis.
 */
export function analyzeHomoglyphs(hostname) {
  if (!hostname || typeof hostname !== 'string') {
    return {
      isPunycode: false,
      unicodeHostname: '',
      hasMixedScript: false,
      scripts: [],
      hasHomoglyphs: false,
      confusables: [],
      canonicalAscii: ''
    };
  }

  const raw = hostname.trim().toLowerCase();
  const isPunycode = raw.includes('xn--') || /[^\u0000-\u007F]/.test(raw);
  const unicodeHostname = decodePunycodeHostname(raw);

  const scriptsSet = new Set();
  const confusables = [];
  let canonicalAscii = '';

  for (const char of unicodeHostname) {
    const script = getCharScript(char);
    if (char !== '.' && char !== '-') {
      scriptsSet.add(script);
    }

    // Check confusable table
    if (CONFUSABLE_MAP.has(char)) {
      const replacement = CONFUSABLE_MAP.get(char);
      confusables.push({
        char,
        codePoint: 'U+' + char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'),
        script,
        mapsTo: replacement
      });
      canonicalAscii += replacement;
    } else {
      canonicalAscii += char;
    }
  }

  const scripts = Array.from(scriptsSet);
  // Mixed script if contains Latin AND another alphabetic script like Cyrillic or Greek
  const hasMixedScript = scripts.includes('Latin') && (scripts.includes('Cyrillic') || scripts.includes('Greek'));
  const hasHomoglyphs = confusables.length > 0;

  return {
    isPunycode,
    unicodeHostname,
    hasMixedScript,
    scripts,
    hasHomoglyphs,
    confusables,
    canonicalAscii
  };
}

/**
 * Normalize a domain or brand name with numeral leet substitutions.
 */
export function normalizeLeetSubstitutions(str) {
  if (!str || typeof str !== 'string') return '';
  let res = str.toLowerCase();
  // Handle 'vv' -> 'w'
  res = res.replace(/vv/g, 'w');
  for (const [digit, char] of NUMERAL_SUBSTITUTIONS.entries()) {
    res = res.replaceAll(digit, char);
  }
  return res;
}

/**
 * Damerau-Levenshtein distance calculation (insertion, deletion, substitution, adjacent transposition).
 */
export function damerauLevenshteinDistance(source, target) {
  if (source === target) return 0;
  if (!source) return target ? target.length : 0;
  if (!target) return source ? source.length : 0;

  const s = source.toLowerCase();
  const t = target.toLowerCase();
  const n = s.length;
  const m = t.length;

  const d = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));

  for (let i = 0; i <= n; i++) d[i][0] = i;
  for (let j = 0; j <= m; j++) d[0][j] = j;

  for (let i = 1; i <= n; i++) {
    for (let j = 1; j <= m; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1,      // deletion
        d[i][j - 1] + 1,      // insertion
        d[i - 1][j - 1] + cost // substitution
      );

      // Transposition
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + cost);
      }
    }
  }

  return d[n][m];
}

/**
 * Calculate lexical similarity ratio between two strings (0.0 to 1.0).
 */
export function lexicalSimilarity(str1, str2) {
  if (!str1 || !str2) return 0.0;
  const dist = damerauLevenshteinDistance(str1, str2);
  const maxLen = Math.max(str1.length, str2.length);
  if (maxLen === 0) return 1.0;
  return Math.max(0.0, 1.0 - (dist / maxLen));
}

/**
 * Convenience alias: decode a full Punycode hostname to Unicode.
 * Used by CanonicalUrlParser for consistent naming.
 */
export function decodePunycode(hostname) {
  return decodePunycodeHostname(hostname);
}
