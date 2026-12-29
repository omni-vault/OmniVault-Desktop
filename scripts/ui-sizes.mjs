// Opens every view and dialog of the window with made-up data in many window sizes and reports what is cut off, covered,
// too narrow or out of reach. Runs in Chromium (the engine of WebView2) without the core.
//   node scripts/ui-sizes.mjs <path of the playwright package> [--shots dir] [--only text] [--lang en,de]
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? null : args.splice(i, 2)[1]; };
const shots = opt('--shots'), only = opt('--only'), langs = (opt('--lang') || 'en,de').split(',');
const pw = await import(args[0] ? pathToFileURL(path.resolve(args[0], 'index.mjs')).href : 'playwright');
const ui = new URL('../ui/', import.meta.url).pathname;
const TYPES = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html' };
const server = http.createServer((q, r) => {
  const f = path.join(ui, path.basename(q.url.split('?')[0]) || 'index.html');
  if (!fs.existsSync(f)) return r.writeHead(404).end();
  r.writeHead(200, { 'content-type': `${TYPES[path.extname(f)] || 'text/plain'}; charset=utf-8`, 'content-security-policy': "default-src 'self'" });
  r.end(fs.readFileSync(f));
}).listen(0, '127.0.0.1');
await new Promise((r) => server.on('listening', r));

// CSS pixels: the smallest window, common halves and quarters of a screen, both sides of each breakpoint, and what
// is left of a small screen with 150 % and 200 % scaling
const SIZES = [[360, 320], [360, 420], [360, 700], [455, 420], [500, 420], [620, 680], [640, 480], [641, 480], [683, 344], [683, 728], [768, 420], [900, 600], [901, 420], [960, 1040], [1000, 680], [1280, 420], [1920, 1040], [3440, 1400]];

/** The core, played by a few made-up accounts with inconvenient contents. */
function mock({ lang, many, locked, pin, hello, tpm = true, keptIn = 'tpm', ask, widths, fill }) {
  for (const [k, v] of Object.entries(widths || {})) localStorage.setItem(`ov.w.${k}`, String(v));
  const LONG = many ? 'Donaudampfschifffahrtselektrizitätenhauptbetriebswerkbauunterbeamtengesellschaft' : 'GitHub';
  const caps = (x) => ({ write: true, types: [1, 2, 3, 4, 5], folders: true, moves: true, favorites: true, trash: true, fields: true, totp: true, notes: true, attachments: true, passkeys: true, history: true, share: false, ...x });
  const accounts = [
    { key: 'a', kind: 'bitwarden', email: many ? 'a.very.long.address.of.somebody@subdomain.department.example.org' : 'me@example.org', server: 'https://vault.example.org', online: true, caps: caps(), count: 1234 },
    { key: 'b', kind: 'passbolt', email: 'Team', server: 'https://p.example', online: true, caps: caps({ share: true, trash: false }), count: 12 },
    ...(many ? Array.from({ length: 12 }, (_, i) => ({ key: `c${i}`, kind: 'kdbx', email: `Account ${i}`, server: '/x', online: i % 2 === 0, caps: caps(), count: i })) : [])];
  const saved = [...accounts.map((a) => ({ ...a, unlocked: !locked })), { key: 'z', kind: 'vault', email: `${LONG} vault`, server: 'https://bao.example', unlocked: false, config: { auth: 'userpass', username: 'me' } }];
  const folders = Array.from({ length: many ? 40 : 3 }, (_, i) => ({ id: `f${i}`, name: i === 1 ? `Private/${LONG}/Shopping` : `Folder ${i}`, account: i % 2 ? 'a' : 'b', count: i }));
  const items = Array.from({ length: 60 }, (_, i) => ({ id: `i${i}`, account: i % 5 ? 'a' : 'b', type: [1, 1, 1, 2, 3, 4, 5][i % 7], title: i === 1 ? LONG.repeat(2) : `Item ${i}`, subtitle: i === 1 ? `${LONG.toLowerCase()}@example.org` : `user${i}@example.org`, favorite: i % 3 === 0, password: true, totp: i % 2 === 0, uri: 'https://example.org/' }));
  const item = {
    id: 'i1', account: 'a', type: 1, name: LONG.repeat(many ? 2 : 1), notes: many ? `Line\n${LONG.repeat(4)}\n`.repeat(12) : 'A note', favorite: true, folderId: 'f1', deleted: false, reprompt: true, organization: false, editable: true, canEdit: true, revisionDate: '2026-12-01T10:00:00Z',
    login: { username: `${LONG.toLowerCase()}@example.org`, password: `x${LONG}!1`.repeat(2), totp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', uris: ['https://example.org/', `https://example.org/${LONG.repeat(3)}`], passkeys: [{ rpId: 'example.org', userName: LONG, credentialId: 'x', creationDate: '2026-01-01T00:00:00Z' }] },
    fields: [{ name: LONG, value: LONG, type: 1 }, { name: 'yes', value: 'true', type: 2 }, { name: 'text', value: 'v', type: 0 }, { name: 'linked', value: '', type: 3 }],
    history: [{ password: 'old', lastUsedDate: '2026-01-01T00:00:00Z' }], attachments: [{ id: 'x', fileName: `${LONG}.pdf`, sizeName: '1.2 MB' }],
  };
  const text = 'correct-horse-battery-staple-'.repeat(many ? 4 : 1);
  const A = {
    settings_get: () => ({ language: lang, autolockSecs: 300, clipboardSecs: 30, hotkey: 'CommandOrControl+Shift+Space', closeToTray: true, showOnStart: true, syncMins: 10, lockWithScreen: true, pin: false, maxSessionHours: 8, offlineDays: 30, hideFromCapture: true, canHideFromCapture: false, canSeeScreenLock: false, noCopy: false }),
    hello_status: () => ({ system: true, ready: !!many, tpm, protection: hello ? keptIn : null, reason: 'NCryptOpenKey 80090016', set: !!hello, restart: keptIn === 'tpm' && !!many, items: hello ? ['a'] : [] }),
    plain_servers: () => [`http://${LONG.toLowerCase()}.example.org:8443`], export_checks: () => [...accounts.map((a, i) => ({ account: a.key, label: a.email, method: ['password', 'pin', 'none'][i % 3] }))],
    autotype_target: () => ({ supported: true, window: { id: 1, program: `C:\\Program Files\\${LONG}\\firefox.exe`, name: 'firefox', title: `${LONG} – Sign in`, kind: 'browser' }, known: false, enter: false, programs: [`C:\\Program Files\\${LONG}\\app.exe`] }),
    browsers_status: () => ({ open: true, waiting: window.OV_WAITING || null, hosts: [{ id: 'firefox', name: 'Firefox, Zen, LibreWolf', set: true }, { id: 'chrome', name: 'Chrome', set: false }], browsers: many ? [{ id: 'x', name: 'Firefox', used: 1798000000, connected: true, lasting: true, twice: true, accounts: accounts.map((a) => a.key), filled: ['https://example.org', `https://${LONG.toLowerCase()}.example`] }, { id: 'y', name: 'A browser with a name of forty letters...', used: 1798000000, accounts: [] }] : [] }),
    browsers_open: () => null,
    update_status: () => ({ version: '1.0.0', supported: true, mode: ask ? '' : 'notify', ready: true, show: many && !ask, checked: 1790000000, stale: true, found: many && !ask ? { version: '1.10.0', date: '2026-12-29' } : null, access: ask || (locked ? 'no' : many ? 'admin' : 'yes'), page: 'https://example.org' }),
    fill_view: () => fill && { no: 1, browser: many ? 'A browser with a name of forty letters...' : 'Firefox', several: many, accounts: 1, foreign: !!fill.frame, ...fill, page: { sub: 'login.', domain: 'example.org', port: null, secure: true, punycode: false, ...(many ? { sub: `${LONG.toLowerCase().slice(0, 60)}.`.repeat(3) } : {}), ...fill.page }, total: many ? 70 : (fill.items || []).length, items: (fill.items || []).flatMap((i) => Array.from({ length: many ? 9 : 1 }, (_, n) => ({ id: `${i.fit}${n}`, title: n ? `Item ${n}` : LONG, user: 'me@example.org', account: 'Team', uris: [], write: true, ...i }))) },
    saved_accounts: () => saved,
    list_items: () => (locked ? { locked: true, pin, hello, total: 0, items: [] } : { locked: false, total: 5000, items, accounts, folders, online: true, counts: { all: 5000, favorites: 20, type1: 4000, type2: 10, type3: 20, type4: 30, type5: 1, nofolder: 9, trash: 3 } }),
    get_item: () => structuredClone(item), totp_code: () => ({ code: '123456', remaining: 20 }), password_strength: () => 3,
    generate_password: () => 'aB3$'.repeat(16), generate_passphrase: () => text, generate_username: () => `${text}@example.org`, generated_list: () => [text, 'short', text], generated_add: () => null,
    report: () => ({ weak: items.slice(0, 9), reused: [items.slice(0, 3), items.slice(4, 6)], duplicates: [items.slice(0, 2)], unsecured: items.slice(0, 2), withoutTotp: items }),
    organizations: () => [{ id: 'o', name: LONG, collections: Array.from({ length: many ? 25 : 2 }, (_, i) => ({ id: `k${i}`, name: i ? `Collection ${i}` : LONG, readOnly: i === 1 })) }],
    permissions: () => Array.from({ length: many ? 15 : 2 }, (_, i) => ({ id: `p${i}`, kind: i % 3 === 2 ? 'Group' : 'User', target: `t${i}`, name: i === 1 ? LONG : `Person ${i}`, detail: `person${i}@example.org`, right: 15, me: i === 0 })),
    mirror_list: () => Array.from({ length: many ? 4 : 1 }, (_, i) => ({ id: `r${i}`, source: 'a', sourceFolder: 'f1', target: 'b', targetFolder: '', enabled: true, deleteMissing: true, copies: 12, last: { at: 1766800000000, created: 1, updated: 2, deleted: 0, skipped: 3, errors: [`${LONG}: refused`] } })),
    sends: () => Array.from({ length: many ? 9 : 1 }, (_, i) => ({ id: `s${i}`, name: i ? `Send ${i}` : LONG, type: i % 2 ? 'file' : 'text', text: 'x', fileName: `${LONG}.txt`, sizeName: '1 KB', deletionDate: '2027-01-01T00:00:00Z', expirationDate: '2027-01-01T00:00:00Z', maxAccessCount: 3, accessCount: 1, hasPassword: true, link: 'https://x' })),
    emergency_list: () => [2, 3, 4].map((status) => ({ id: `e${status}`, status, takeover: false, waitDays: 7, name: LONG, email: 'e@example.org' })),
  };
  window.__TAURI__ = { core: { invoke: async (cmd) => (A[cmd] ? A[cmd]() : null) }, event: { listen: async (name, f) => { (window.OV_EVENTS ||= {})[name] = f; return () => {}; } } };
}

// views: [name, options, function run in the page]
const NORMAL = {}, LOCKED = { locked: true };
const kinds = ['bitwarden', 'kdbx', 'pass', 'vault', 'passbolt', 'psono', 'onepassword', 'lastpass', 'dashlane'];
const VIEWS = [
  ...kinds.map((k) => [`sign-in ${k}`, LOCKED, `acctSelect.value = ''; applyAccount(); setKind('${k}'); $('apiKeyRow').open = true; $('error').textContent = 'server not reachable: something long went wrong while connecting to https://example.org:8443/api'; focusForm()`]),
  ['sign-in second factor', LOCKED, `acctSelect.value = 'a'; applyAccount(); offered = [0, 1, 3]; useFactor(1)`],
  ['sign-in organization', LOCKED, `acctSelect.value = ''; applyAccount(); setKind('bitwarden'); $('ssoRow').open = true; $('error').textContent = t('No answer from the browser. Please try again.')`],
  ['sign-in waiting for the key', LOCKED, `acctSelect.value = 'a'; applyAccount(); offered = [0, 2, 7]; busy = true; useFactor(7); $('stop').hidden = false`],
  ['add account', NORMAL, `startAdd()`],
  ['pin', { locked: true, pin: true }, `$('pinError').textContent = t('Wrong PIN. Too many attempts: sign in with the master password')`],
  ['windows hello', { locked: true, hello: true }, `$('pinError').textContent = t('Windows no longer has the key for OmniVault, for example because Windows Hello was reset. Remove Windows Hello in the settings and set it up again')`],
  ['windows hello and pin', { locked: true, pin: true, hello: true }, `$('pinError').textContent = t('Windows Hello was cancelled')`],
  ['list', NORMAL, `0`],
  ['list, wide columns', { widths: { side: 360, list: 640 } }, `openItem('i1')`],
  ['list, narrow columns', { widths: { side: 140, list: 220 } }, `openItem('i1')`],
  ['sidebar', NORMAL, `getComputedStyle($('burger')).display !== 'none' && drawer(true)`],
  ['several selected', NORMAL, `S.items.slice(0, 5).forEach((i) => S.marked.add(i.id)); renderList()`],
  ['several selected, trash', NORMAL, `(async () => { await setView('trash'); S.marked.add('i1'); renderList(); })()`],
  ['detail', NORMAL, `openItem('i1')`],
  ...[1, 2, 3, 4, 5].map((n) => [`new type ${n}`, NORMAL, `newItem(${n})`]),
  ['edit', NORMAL, `openItem('i1').then(() => { S.mode = 'edit'; renderDetail(); })`],
  ['auto-type hint', NORMAL, `(async () => { S.query = 'x'; await loadTarget(); })()`],
  ['auto-type question', NORMAL, `autotype('i1')`],
  ['auto-type options', NORMAL, `typeOptions('i1')`],
  ['item menu', NORMAL, `itemMenu({ clientX: innerWidth - 20, clientY: innerHeight - 20 }, S.items[1])`],
  ['account menu', NORMAL, `openMenu(280, 60, accountMenu(S.accounts[0]))`],
  ['new item', NORMAL, `$('new').click()`],
  ['first closing', NORMAL, `window.OV_EVENTS['ov:closing']()`],
  ['message', NORMAL, `toast('The database was changed by another program. It has been loaded again; please repeat the change.')`],
  ['question http', NORMAL, `void answer('confirm:' + JSON.stringify({ kind: 'http', server: 'http://' + S.items[1].title.toLowerCase() + '.example.org' }))`],
  ['question key derivation', NORMAL, `void answer('confirm:' + JSON.stringify({ kind: 'kdf', before: 'Argon2id, 3, 64 MiB, 4', now: 'PBKDF2, 5000' }))`],
  ['question program', NORMAL, `void answer('confirm:' + JSON.stringify({ kind: 'program', name: 'gpg', moved: true, before: '/usr/bin/gpg', value: { path: '/home/me/' + S.items[1].title + '/gpg' } }))`],
  ['question recipients', NORMAL, `void answer('confirm:' + JSON.stringify({ kind: 'readers', changed: true, readers: S.items.slice(0, 6).map((i) => ({ name: i.title, changed: true, fingerprint: 'AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111 2222 3333' })) }))`],
  ['long result', NORMAL, `showResult({ errors: S.items.map((i) => i.title + ': refused') }, 'Done')`],
  ['master password', NORMAL, `void askMaster('i1')`],
  ['master password or windows hello', NORMAL, `void askMaster('i1', true)`],
  ['delete for good', NORMAL, `bulk(['i0'], 'trash')`],
  ['copy', NORMAL, `copyDialog(['i1'])`], ['to folder', NORMAL, `bulkFolder(['i1'])`],
  ['collections', NORMAL, `collectionsDialog({ id: 'i1', account: 'a' })`], ['share', NORMAL, `shareDialog('i0', S.items[1].title, 'b', true)`],
  ['folder', NORMAL, `folderDialog(S.folders[1])`], ['color', NORMAL, `colorDialog(S.accounts[0])`],
  ...['password', 'passphrase', 'pin'].map((m) => [`generator ${m}`, NORMAL, `GEN.mode = '${m}'; generatorDialog(() => {}); [...document.querySelectorAll('#modalBox .buttons button')][0].click()`]),
  ['user name', NORMAL, `usernameDialog(() => {})`], ['qr', NORMAL, `qrDialog(() => {})`],
  ['check', NORMAL, `reportDialog().then(() => document.querySelectorAll('#modalBox details').forEach((d) => { d.open = true; }))`],
  ['import and export', NORMAL, `transferDialog()`], ['mirror', NORMAL, `mirrorDialog()`],
  ['sends', NORMAL, `sendsDialog('a')`],
  ['send', NORMAL, `sendsDialog('a').then(() => new Promise((r) => setTimeout(r, 30))).then(() => document.querySelectorAll('#modalBox .acts button')[1].click())`],
  ['emergency', NORMAL, `emergencyDialog('a')`],
  ['connect a browser', NORMAL, `window.OV_WAITING = { name: 'A browser with a name of forty letters...', code: '012345' }; settingsDialog().then(connectBrowser).then(() => new Promise((r) => setTimeout(r, 700)))`],
  ['accounts of a browser', NORMAL, `browserAccounts({ id: 'x', name: 'Firefox', accounts: ['a'] })`],
  ...Object.entries({
    fits: { items: [{ fit: 'fits' }] },
    'no address': { items: [{ fit: 'unknown', bind: true, reprompt: true }] },
    'other address': { page: { punycode: true }, items: [{ fit: 'other', uris: ['https://login.example.com/a/long/path/of/a/page', 'https://example.net'], reprompt: true }] },
    http: { page: { secure: false, port: 8080 }, items: [{ fit: 'other', http: true, uris: ['https://example.org'] }] },
    frame: { frame: { sub: 'login.', domain: 'example.net', port: 8443, secure: true, punycode: false }, items: [{ fit: 'other', uris: ['https://example.net'] }] },
    'no account': { accounts: 0 },
    'changed address': { items: [{ fit: 'other', bind: true, uris: ['https://example.net'] }] },
    'locked accounts': { closed: ['me@example.org', 'somebody.with.a.long.name@mail.department.example.org', 'third'].map((name) => ({ key: name, name })), items: [{ fit: 'fits' }] },
  }).map(([k, fill]) => [`confirm a login, ${k}`, { fill }, `document.querySelector('#choices button')?.click(); document.querySelector('#advice details')?.setAttribute('open', '')`]),
  ['confirm a login, disconnect', { fill: { items: [{ fit: 'fits' }] } }, `$('disconnect').click()`],
  ['settings, windows hello', { hello: true }, `settingsDialog()`],
  ['settings, windows hello without tpm', { hello: true, tpm: false, keptIn: 'software' }, `settingsDialog().then(() => { $('modalBox').scrollTop = 420; })`],
  ['settings, windows hello by software', { hello: true, keptIn: 'software' }, `settingsDialog().then(() => { $('modalBox').scrollTop = 420; })`],
  ['settings, windows hello key lost', { hello: true, keptIn: 'missing' }, `settingsDialog().then(() => { $('modalBox').scrollTop = 420; })`],
  ['settings, windows hello unclear', { hello: true, keptIn: 'unknown' }, `settingsDialog().then(() => { $('modalBox').scrollTop = 420; })`],
  ['update bar', NORMAL, `0`],
  ['update bar, locked', LOCKED, `0`],
  ['update question', { locked: true, ask: 'yes' }, `0`],
  ['update question, all users', { ask: 'admin' }, `0`],
  ['update', NORMAL, `updateDialog()`],
  ['update by hand', LOCKED, `updateDialog()`],
  ['settings', NORMAL, `settingsDialog().then(() => document.querySelectorAll('#modalBox details').forEach((d) => { d.open = true; }))`],
];

/** Runs in the page: everything that can be used must be reachable by scrolling, visible, uncovered and readable. */
function audit() {
  const out = new Set();
  const W = innerWidth, H = innerHeight;
  const layer = document.querySelector('dialog.ask') || document.getElementById('menu') || (document.getElementById('modal').hidden ? null : document.getElementById('modalBox')) || (document.querySelector('#app.side-open') ? document.getElementById('side') : document.body);
  const name = (el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${typeof el.className === 'string' && el.className ? `.${el.className.replace(/ /g, '.')}` : ''} "${(el.textContent || el.value || el.placeholder || el.getAttribute('aria-label') || '').trim().slice(0, 28)}"`;
  const seen = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden' && el.checkVisibility(); };
  const scrollers = [...document.querySelectorAll('html, body, #app, .sec, #listPane, .row')].filter(seen);
  for (const el of layer.querySelectorAll('button, input, select, textarea, summary')) {
    if (!seen(el)) continue;
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    const r = el.getBoundingClientRect();
    if (r.left < -1 || r.right > W + 1 || r.top < -1 || (r.bottom > H + 1 && r.height < H)) { out.add(`outside the window: ${name(el)} ${[r.left, r.top, r.right, r.bottom].map(Math.round)}`); continue; }
    const hit = document.elementFromPoint((Math.max(0, r.left) + Math.min(W, r.right)) / 2, (Math.max(0, r.top) + Math.min(H, r.bottom)) / 2);
    if (!el.disabled && hit && hit !== el && !el.contains(hit) && !hit.contains(el)) out.add(`covered: ${name(el)} by ${name(hit)}`);
    if (el.tagName === 'BUTTON' && el.scrollWidth > el.clientWidth + 1 && !el.querySelector('.ell')) out.add(`text cut off: ${name(el)}`);
    if (el.tagName === 'BUTTON' && el.closest('#listPane header, .head, .buttons, .foot, .acts') && r.height > 46) out.add(`button text wraps: ${name(el)}`);
    if (/^(SELECT|TEXTAREA|INPUT)$/.test(el.tagName) && !/checkbox|radio|color|range|file/.test(el.type) && r.width < 90) out.add(`too narrow (${Math.round(r.width)}): ${name(el)}`);
    if (r.height < 13) out.add(`too low (${Math.round(r.height)}): ${name(el)}`);
  }
  for (const s of scrollers) if (getComputedStyle(s).overflowY === 'hidden' && (s.scrollTop || s.scrollLeft)) { out.add(`contents outside a box that cannot scroll: ${name(s)}`); s.scrollTop = s.scrollLeft = 0; }
  for (const el of layer.querySelectorAll('*')) {
    if (!seen(el) || /^(INPUT|SELECT|TEXTAREA|OPTION)$/.test(el.tagName)) continue;
    const c = getComputedStyle(el);
    if (c.overflowX !== 'visible' && el.scrollWidth > el.clientWidth + 1 && c.textOverflow !== 'ellipsis' && c.display !== 'inline') out.add(`cut off sideways (${el.scrollWidth} in ${el.clientWidth}): ${name(el)}`);
    if (c.display.startsWith('inline') === false && c.overflowX === 'visible') { const r = el.getBoundingClientRect(); if (r.right > W + 1 || r.left < -1) out.add(`wider than the window: ${name(el)}`); }
  }
  for (const el of layer.querySelectorAll('h2, h3, span, label, p, button')) { const r = el.getBoundingClientRect(); if (seen(el) && r.width < 100 && r.height > 80 && !el.querySelector('input, select')) out.add(`squeezed into a column: ${name(el)}`); }
  // usable room for reading and for the list
  for (const [id, w, h] of [['list', 180, 120], ['detail', 250, 200]]) { const el = document.getElementById(id); if (el && layer === document.body && seen(el)) { const r = el.getBoundingClientRect(); if (r.width < w || r.height < h) out.add(`#${id} has only ${Math.round(r.width)}×${Math.round(r.height)}`); } }
  if (layer.id === 'modalBox') { const b = layer.querySelector('.buttons'); layer.scrollTop = 0; if (b) { const r = b.getBoundingClientRect(); if (r.top >= H || r.bottom > H + 1) out.add('dialog buttons not in view'); } }
  return [...out];
}

const browser = await pw.chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
let checks = 0;
const found = new Map();
for (const lang of langs) {
  for (const many of [false, true]) {
    const queue = VIEWS.filter(([name]) => !only || name.includes(only));
    await Promise.all(Array.from({ length: 5 }, async () => { for (let v; (v = queue.shift());) {
      const [name, o, run] = v;
      const page = await browser.newPage();
      const address = `http://127.0.0.1:${server.address().port}/${o.fill ? 'fill.html' : ''}`;
      page.on('pageerror', (e) => found.set(`${name}: ${e.message}`, ['error']));
      await page.addInitScript(mock, { lang, many, ...o });
      for (const [width, height] of SIZES) {
        await page.setViewportSize({ width, height });
        await page.goto(address);
        await page.waitForFunction(() => (document.getElementById('fill') ? !document.getElementById('fill').hidden : !document.getElementById('app').hidden || !document.getElementById('unlock').hidden || !document.getElementById('pinForm').hidden));
        await page.waitForTimeout(20);
        await page.evaluate(run);
        await page.waitForTimeout(60);
        if (shots && lang === 'de' && many) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: path.join(shots, `${name.replace(/\W+/g, '-')}-${width}x${height}.png`) }); }
        for (const x of await page.evaluate(audit)) { const k = `${name}: ${x.replace(/\(\d+( in \d+)?\)/, '').replace(/ -?\d+,-?\d+,-?\d+,-?\d+$/, '')}`; found.set(k, [...(found.get(k) || []), `${width}x${height}${many ? '+' : ''}/${lang}`]); }
        checks++;
      }
      // the same view while the window is being resized, without loading it again
      await page.setViewportSize({ width: 1280, height: 720 });
      await page.goto(address);
      await page.waitForTimeout(60);
      await page.evaluate(run);
      await page.waitForTimeout(60);
      for (const [width, height] of [[700, 500], [360, 420], [1000, 680]]) {
        await page.setViewportSize({ width, height });
        await page.waitForTimeout(40);
        for (const x of await page.evaluate(audit)) found.set(`${name}, resized: ${x}`, [...(found.get(`${name}, resized: ${x}`) || []), `${width}x${height}`]);
        checks++;
      }
      await page.close();
    } }));
  }
}
await browser.close();
server.close();
console.log(`${checks} combinations, ${found.size} kinds of problems`);
for (const [k, v] of found) console.log(`${k}\n    ${v.slice(0, 5).join(' ')}${v.length > 5 ? ` … (${v.length})` : ''}`);
process.exitCode = found.size ? 1 : 0;
