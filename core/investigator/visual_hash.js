/**
 * Trust Layer 2.0 — Dependency-free perceptual hashing for screenshots.
 *
 * Decodes 8-bit non-interlaced PNGs (what Chromium screenshots produce) with
 * node:zlib, then computes:
 *   - a global 64-bit difference hash (dHash) of the whole viewport,
 *   - a 4×4 grid of regional dHashes (so matches can name WHICH regions match),
 *   - a coarse 8×5 luminance layout signature.
 *
 * Metric definitions (deliberately simple and documented, NOT calibrated):
 *   regionDistance = Hamming distance between two 64-bit dHashes (0–64).
 *   A region "matches" when distance ≤ REGION_MATCH_MAX_DISTANCE.
 */
import zlib from 'node:zlib';

export const VISUAL_HASH_VERSION = 'tl-dhash-grid-v1';
export const GRID_COLS = 4;
export const GRID_ROWS = 4;
export const REGION_MATCH_MAX_DISTANCE = 10;
export const GLOBAL_MATCH_MAX_DISTANCE = 12;

export function decodePng(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 33 || !buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) throw new Error('not a PNG');
  let offset = 8, width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
  const idat = [];
  while (offset + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('latin1', offset + 4, offset + 8);
    const data = buffer.subarray(offset + 8, offset + 8 + length);
    if (type === 'IHDR') { width = data.readUInt32BE(0); height = data.readUInt32BE(4); bitDepth = data[8]; colorType = data[9]; interlace = data[12]; }
    else if (type === 'IDAT') idat.push(data);
    else if (type === 'IEND') break;
    offset += 12 + length;
  }
  if (bitDepth !== 8 || interlace !== 0 || ![0, 2, 4, 6].includes(colorType)) throw new Error('unsupported PNG format');
  if (width < 1 || height < 1 || width * height > 16_000_000) throw new Error('PNG dimensions out of range');
  const channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[colorType];
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const pixels = Buffer.alloc(stride * height);
  let previous = Buffer.alloc(stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const out = pixels.subarray(y * stride, (y + 1) * stride);
    for (let x = 0; x < stride; x++) {
      const a = x >= channels ? out[x - channels] : 0;
      const b = previous[x];
      const c = x >= channels ? previous[x - channels] : 0;
      let value = line[x];
      if (filter === 1) value += a;
      else if (filter === 2) value += b;
      else if (filter === 3) value += (a + b) >> 1;
      else if (filter === 4) { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); value += pa <= pb && pa <= pc ? a : (pb <= pc ? b : c); }
      out[x] = value & 255;
    }
    previous = out;
  }
  const luminance = new Float32Array(width * height);
  for (let i = 0, p = 0; i < width * height; i++, p += channels) {
    luminance[i] = channels >= 3 ? 0.299 * pixels[p] + 0.587 * pixels[p + 1] + 0.114 * pixels[p + 2] : pixels[p];
  }
  return { width, height, luminance };
}

function sampleGrid(image, x0, y0, w, h, cols, rows) {
  const out = new Float32Array(cols * rows);
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
    const sx = Math.floor(x0 + (c * w) / cols), ex = Math.max(sx + 1, Math.floor(x0 + ((c + 1) * w) / cols));
    const sy = Math.floor(y0 + (r * h) / rows), ey = Math.max(sy + 1, Math.floor(y0 + ((r + 1) * h) / rows));
    let sum = 0, n = 0;
    const stepX = Math.max(1, Math.floor((ex - sx) / 6)), stepY = Math.max(1, Math.floor((ey - sy) / 6));
    for (let y = sy; y < ey && y < image.height; y += stepY) for (let x = sx; x < ex && x < image.width; x += stepX) { sum += image.luminance[y * image.width + x]; n++; }
    out[r * cols + c] = n ? sum / n : 0;
  }
  return out;
}

function dHash(image, x0, y0, w, h) {
  const g = sampleGrid(image, x0, y0, w, h, 9, 8);
  let bits = '';
  for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) bits += g[r * 9 + c] > g[r * 9 + c + 1] ? '1' : '0';
  return BigInt(`0b${bits}`).toString(16).padStart(16, '0');
}

export function hammingHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return 64;
  let x = BigInt(`0x${a}`) ^ BigInt(`0x${b}`), n = 0;
  while (x) { n += Number(x & 1n); x >>= 1n; }
  return n;
}

/** @returns {{version, width, height, global, regions: string[], layout: number[], uniform: boolean}} */
export function visualHashFromPng(buffer) {
  const image = decodePng(buffer);
  const regions = [];
  for (let r = 0; r < GRID_ROWS; r++) for (let c = 0; c < GRID_COLS; c++) {
    regions.push(dHash(image, (c * image.width) / GRID_COLS, (r * image.height) / GRID_ROWS, image.width / GRID_COLS, image.height / GRID_ROWS));
  }
  const layout = [...sampleGrid(image, 0, 0, image.width, image.height, 8, 5)].map(v => Math.round(v));
  const spread = Math.max(...layout) - Math.min(...layout);
  return { version: VISUAL_HASH_VERSION, width: image.width, height: image.height, global: dHash(image, 0, 0, image.width, image.height), regions, layout, uniform: spread < 6 };
}

/** Compare two visual hashes. Returns per-region distances and the matched region indices. */
export function compareVisualHashes(a, b) {
  if (!a || !b || a.version !== b.version || a.version !== VISUAL_HASH_VERSION) return { comparable: false, reason: 'Visual hashes are missing or use different versions.' };
  if (a.uniform || b.uniform) return { comparable: false, reason: 'At least one screenshot is visually uniform (blank or single-colour), so similarity would be meaningless.' };
  const regionDistances = a.regions.map((h, i) => hammingHex(h, b.regions[i]));
  const matchedRegions = regionDistances.map((d, i) => (d <= REGION_MATCH_MAX_DISTANCE ? i : -1)).filter(i => i >= 0);
  const layoutDelta = a.layout.reduce((sum, v, i) => sum + Math.abs(v - (b.layout[i] ?? 0)), 0) / a.layout.length;
  return { comparable: true, globalDistance: hammingHex(a.global, b.global), regionDistances, matchedRegions,
    matchedRegionCount: matchedRegions.length, regionCount: regionDistances.length, meanLayoutLuminanceDelta: Math.round(layoutDelta),
    metric: `dHash Hamming distance (0–64); region match ≤ ${REGION_MATCH_MAX_DISTANCE}; uncalibrated.` };
}

export function regionName(index) {
  const row = ['top', 'upper-middle', 'lower-middle', 'bottom'][Math.floor(index / GRID_COLS)];
  const col = ['left', 'centre-left', 'centre-right', 'right'][index % GRID_COLS];
  return `${row} ${col}`;
}
