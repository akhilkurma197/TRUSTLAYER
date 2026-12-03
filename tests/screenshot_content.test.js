// A blank capture is detected, retried a bounded number of times, and never replaced by another image.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { test } from 'node:test';
import { captureWithContentCheck, screenshotContent, verifySavedScreenshot } from '../core/investigators/screenshot_content.js';

function png(width, height, pixel) {
  const raw = Buffer.alloc((width * 3 + 1) * height);
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) raw.set(pixel(x, y), y * (width * 3 + 1) + 1 + x * 3);
  const chunk = (type, data) => { const head = Buffer.alloc(8); head.writeUInt32BE(data.length, 0); head.write(type, 4, 'latin1'); return Buffer.concat([head, data, Buffer.alloc(4)]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr.set([8, 2, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const white = png(160, 100, () => [255, 255, 255]);
const page = png(160, 100, (x, y) => (y > 20 && y < 40 && x % 3 ? [20, 20, 20] : [255, 255, 255]));

test('flat and undecodable images are blank; a page with text is not', () => {
  assert.equal(screenshotContent(white).blank, true);
  assert.deepEqual([screenshotContent(page).blank, screenshotContent(page).width], [false, 160]);
  assert.equal(screenshotContent(Buffer.from('not an image')).decodable, false);
});

test('capture is retried until the page paints, and stays honestly blank if it never does', async () => {
  const waits = [], frames = [white, page];
  const painted = await captureWithContentCheck(async () => frames.shift(), async ms => waits.push(ms));
  assert.deepEqual([painted.content.blank, painted.content.attempts, waits], [false, 2, [1500]]);
  const never = await captureWithContentCheck(async () => white, async () => {});
  assert.deepEqual([never.content.blank, never.content.attempts], [true, 3]);
  assert.equal(never.buffer, white);
});

test('a saved artifact is usable only if present, complete and decodable', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-shot-'));
  const at = (name, bytes) => { const file = path.join(dir, name); fs.writeFileSync(file, bytes); return file; };
  assert.match(verifySavedScreenshot(path.join(dir, 'missing.png')).reason, /not saved/);
  assert.match(verifySavedScreenshot(at('short.png', page.subarray(0, 40))).reason, /truncated/);
  assert.match(verifySavedScreenshot(at('broken.png', Buffer.alloc(500, 7))).reason, /decoded/);
  assert.deepEqual([verifySavedScreenshot(at('ok.png', page)).ok, verifySavedScreenshot(at('white.png', white)).blank], [true, true]);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a sparse page is not blank: a single short line on a full-size white viewport', () => {
  const sparse = png(1280, 800, (x, y) => (x >= 24 && x < 300 && y >= 55 && y < 70 && x % 4 === 0 ? [0, 0, 0] : [255, 255, 255]));
  assert.equal(screenshotContent(sparse).blank, false, 'about 0.1% of the picture is text');
  assert.equal(screenshotContent(png(1280, 800, () => [250, 250, 250])).blank, true);
  assert.equal(screenshotContent(png(1280, 800, (x, y) => (x < 3 && y < 3 ? [0, 0, 0] : [255, 255, 255]))).blank, true, 'a few stray pixels are not content');
});

