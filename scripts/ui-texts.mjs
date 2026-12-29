// Lists the texts of the window (English) and, per language of ui/i18n.js, which translations are missing or unused.
// node scripts/ui-texts.mjs [--list]
import fs from 'node:fs';
import vm from 'node:vm';

const read = (f) => fs.readFileSync(new URL(`../ui/${f}`, import.meta.url), 'utf8');
const texts = new Set();
const str = String.raw`'((?:[^'\\]|\\.)*)'`;
const add = (s) => texts.add(s.replace(/\\(.)/g, '$1'));
for (const f of ['app.js', 'tools.js', 'core.js', 'autotype.js', 'fill.js', 'update.js']) {
  const src = read(f);
  // t('…'), t(cond ? '…' : '…') and the tables of labels that are passed to t() later
  for (const m of src.matchAll(new RegExp(String.raw`\bt\(\s*${str}`, 'g'))) add(m[1]);
  for (const m of src.matchAll(new RegExp(String.raw`\bt\([^'()]*\? ${str} : ${str}`, 'g'))) { add(m[1]); add(m[2]); }
  for (const m of src.matchAll(new RegExp(String.raw`\b(?:label|hint): ${str}`, 'g'))) add(m[1]);
  for (const m of src.matchAll(new RegExp(String.raw`^(?:const|  const) (?:STATUS|SECOND|SECOND_HINT|DUO_HINT|KEY_HINT|RIGHTS|names|FIELD_TYPES) = (.*)$`, 'gm'))) for (const x of m[1].matchAll(new RegExp(str, 'g'))) add(x[1]);
  for (const m of src.matchAll(/options: \[\[(.*?)\]\]/g)) for (const x of m[1].matchAll(new RegExp(String.raw`, ${str}`, 'g'))) add(x[1]);
  for (const m of src.matchAll(/^  \d: \{ key.*fields: (.*)$/gm)) for (const x of m[1].matchAll(new RegExp(String.raw`\['\w+', ${str}`, 'g'))) add(x[1]);
  for (const m of src.matchAll(/\['(?:Ctrl|↑|Enter|Esc)[^']*', '([^']+)'\]/g)) add(m[1]);
}
for (const m of read('index.html').matchAll(/data-tp?="([^"]+)"/g)) texts.add(m[1]);

if (process.argv.includes('--list')) console.log([...texts].join('\n'));
const w = {};
for (const f of fs.readdirSync(new URL('../ui/', import.meta.url)).filter((x) => /^i18n.*\.js$/.test(x)).sort((a, b) => a.length - b.length)) vm.runInNewContext(read(f), { window: w });
let bad = 0;
for (const [code] of w.OV_LANGUAGES) {
  if (code === 'en') continue;
  const have = w.OV_TEXTS[code] || {};
  const missing = [...texts].filter((x) => !(x in have));
  const vars = (s) => (s.match(/\{\w+\}/g) || []).sort().join();
  const wrong = Object.entries(have).filter(([k, v]) => vars(k) !== vars(v)).map(([k]) => k);
  console.error(`${code}: ${Object.keys(have).length} texts, ${missing.length} missing, ${wrong.length} with wrong placeholders`);
  for (const x of [...missing, ...wrong]) console.error(`  ${x}`);
  bad += missing.length + wrong.length;
}
process.exitCode = bad ? 1 : 0;
