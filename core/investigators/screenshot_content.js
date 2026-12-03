/**
 * Trust Layer — Is a captured viewport actually showing something? A screenshot file that exists can still be a
 * single flat colour (captured before the page painted). Nothing is ever substituted for it: the result is
 * recorded, the capture is retried a bounded number of times, and a still-blank image is labelled as blank.
 */
import fs from 'node:fs';
import { decodePng } from '../investigator/visual_hash.js';

// Blank means nothing is drawn. A share of the picture cannot decide that: one heading on white covers 0.3% of it.
export const BLANK_DIFFERING_PIXELS = 64;

/** @returns {{ decodable: boolean, width: number|null, height: number|null, differingPixels: number|null, blank: boolean }} */
export function screenshotContent(buffer) {
  try {
    const { width, height, luminance } = decodePng(buffer);
    // The background is the most common brightness; every pixel clearly different from it counts as something drawn.
    const counts = new Array(256).fill(0);
    for (const value of luminance) counts[Math.min(255, Math.round(value))]++;
    const background = counts.indexOf(Math.max(...counts));
    let differingPixels = 0;
    for (const value of luminance) if (Math.abs(value - background) > 8) differingPixels++;
    return { decodable: true, width, height, differingPixels, blank: differingPixels < BLANK_DIFFERING_PIXELS };
  } catch {
    return { decodable: false, width: null, height: null, differingPixels: null, blank: true };
  }
}

/**
 * Capture until the viewport is not blank, waiting between attempts. The last image is always the one returned.
 * @param {() => Promise<Buffer>} capture
 * @param {(ms: number) => Promise<void>} wait
 */
export async function captureWithContentCheck(capture, wait, delays = [1500, 3000]) {
  let buffer = await capture(), content = screenshotContent(buffer), attempts = 1;
  for (const delay of delays) {
    if (!content.blank) break;
    await wait(delay);
    buffer = await capture(); content = screenshotContent(buffer); attempts++;
  }
  return { buffer, content: { ...content, attempts, capturedAt: Date.now() } };
}

/** The artifact as persisted: present, a sensible size, decodable. Says exactly what is wrong when it is not. */
export function verifySavedScreenshot(file) {
  let bytes;
  try { bytes = fs.readFileSync(file); } catch { return { ok: false, reason: 'The screenshot file was not saved.', bytes: 0 }; }
  if (bytes.length < 100) return { ok: false, reason: 'The saved screenshot file is empty or truncated.', bytes: bytes.length };
  const content = screenshotContent(bytes);
  if (!content.decodable) return { ok: false, reason: 'The saved screenshot cannot be decoded as an image.', bytes: bytes.length };
  return { ok: true, bytes: bytes.length, width: content.width, height: content.height, blank: content.blank };
}
