// Writes update.json, the file that tells installed apps about a release. It is signed by hand afterwards, see README.
//   node scripts/update-manifest.mjs <version> <folder> windows-x86_64=<zip> [linux-x86_64=<zip>]
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [version, dir, ...list] = process.argv.slice(2);
if (!/^(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/.test(version || '') || !list.length) throw new Error('usage: update-manifest.mjs <version> <folder> <target>=<zip> …');
const packages = {};
for (const entry of list) {
  const [target, file] = entry.split('=');
  if (!/^(windows|linux)-x86_64$/.test(target) || !file || path.basename(file) !== file || !file.includes(target)) throw new Error(`${entry}: the file name must contain the target, for example OmniVault-${version}-windows-x86_64.zip`);
  const data = fs.readFileSync(path.join(dir, file));
  packages[target] = { file, size: data.length, sha256: crypto.createHash('sha256').update(data).digest('hex') };
}
const out = { app: 'org.omnivault.desktop', version, date: new Date().toISOString().slice(0, 10), packages };
fs.writeFileSync(path.join(dir, 'update.json'), `${JSON.stringify(out, null, 2)}\n`);
console.log(`${path.join(dir, 'update.json')} written for ${version}`);
