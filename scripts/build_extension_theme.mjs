// Copies the website's own CSS rules into the extension, so the side panel uses the site's design rather than an
// imitation of it. Run after changing the landing page styles:  node scripts/build_extension_theme.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WANTED = /^(?:\*|:root|html|body(?:::before)?|\.(?:brand|brand-icon|brand-text|card|btn|system-status|status-indicator|eyebrow|eyebrow-dot|url-form|url-form-status|ua-decision|ua-tag|ua-item|ua-sub|ua-empty|spinner|signal-label))(?![\w-])/;
const KEYFRAMES = /^@keyframes\s+(?:pulse-dot|spin)\b/;

/** Top-level CSS statements, each as { head, text }. */
function statements(css) {
  const out = [];
  let depth = 0, start = 0;
  for (let i = 0; i < css.length; i++) {
    if (css[i] === '{') depth++;
    else if (css[i] === '}' && --depth === 0) {
      const text = css.slice(start, i + 1).trim();
      out.push({ head: text.slice(0, text.indexOf('{')).trim(), text });
      start = i + 1;
    }
  }
  return out;
}

export function buildTheme(html) {
  const style = /<style>([\s\S]*?)<\/style>/.exec(html.replace(/\r\n/g, '\n'))?.[1];
  if (!style) throw new Error('index.html has no style block');
  const css = style.replace(/\/\*[\s\S]*?\*\//g, '');
  const kept = statements(css).filter(({ head }) => KEYFRAMES.test(head) || (!head.startsWith('@') && head.split(',').every(s => WANTED.test(s.trim()))));
  return `/* GENERATED from index.html by scripts/build_extension_theme.mjs. Do not edit by hand. */\n${kept.map(s => s.text.replace(/\n\s+/g, '\n  ')).join('\n')}\n`;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  fs.writeFileSync(path.join(root, 'extension', 'sidepanel', 'site.css'), buildTheme(fs.readFileSync(path.join(root, 'index.html'), 'utf8')));
  for (const name of ['matrix-rain.js', 'matrix-rain.css']) fs.copyFileSync(path.join(root, 'vendor', name), path.join(root, 'extension', 'vendor', name));
  console.log('extension theme rebuilt');
}
