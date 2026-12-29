'use strict';
// Small helpers shared by all views: calls to the core, building elements, texts, messages and dialogs.

const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);

// ---------- calls ----------

/** The core stops with `confirm:{…}` when something new or changed needs an answer, see crates/app/src/trust.rs. */
const QUESTION = /confirm:(\{.*\})/s;

/** Calls the core. If it asks something first, the call is repeated once the user agreed. */
async function invoke(cmd, args) {
  for (let asked = 0; ; asked++) {
    try {
      return await window.__TAURI__.core.invoke(cmd, args);
    } catch (err) {
      // several questions can follow each other, but not without end
      if (asked > 9 || !QUESTION.test(String(err))) throw err;
      if (!(await answer(String(err)))) throw t('Stopped.');
    }
  }
}

/**
 * Asks after unlocking whether the security settings are right, if the core cannot vouch for them: once after the
 * update that began to encrypt them, or if the file is missing or was changed. "Later" leaves the strict ones on.
 */
async function askProtection() {
  const p = await invoke('protection');
  if (!p || p.state !== 'asking' || document.querySelector('dialog.protection')) return;
  const s = p.settings;
  const time = (secs) => (!secs ? t('Never') : secs < 120 ? t('{n} seconds', { n: secs }) : t('{n} minutes', { n: Math.round(secs / 60) }));
  const yesNo = (b) => (b ? t('On') : t('Off'));
  const row = (k, v) => h('div', { class: 'row' }, h('span', { class: 'k' }, k), h('span', { class: 'v' }, v));
  const some = (k, l) => (l.length ? [row(k, l.join(', '))] : []);
  const rows = s ? [
    row(t('Lock the vault after'), time(s.autolockSecs)), row(t('Lock with the screen'), yesNo(s.lockWithScreen)),
    row(t('Ask for the master passwords again after'), s.maxSessionHours ? t('{n} hours', { n: s.maxSessionHours }) : t('Off')),
    row(t('Clear the clipboard after'), time(s.clipboardSecs)), row(t('Copying to the clipboard'), yesNo(!s.noCopy)),
    row(t('Hidden from screenshots'), yesNo(s.hideFromCapture)), row(t('Breach check'), yesNo(s.breachCheck)),
    ...some(t('Servers without encryption (http)'), p.http), ...some(t('Programs for auto-type'), p.autotype),
    ...some(t('Mirror accounts'), p.mirrors.map((m) => m.join(' → '))), ...some(t('Browsers that get logins'), p.browsers.map(([name, l]) => `${name} (${l.join(', ')})`))] : [];
  const why = {
    new: t('From now on OmniVault stores these settings encrypted. Until now, or because the encrypted file is missing, they were not protected. Check that they are the ones you chose.'),
    changed: t('The encrypted settings are not the ones OmniVault stored last. Another program may have changed them. After a change of the encryption key of your Bitwarden account this is normal.'),
    lost: t('The encrypted settings cannot be opened any more, for example because the keychain of the system was cleared. OmniVault starts again with strict settings, and you can change them.'),
  }[p.reason];
  // the title has the focus, so that the reason is in view and Enter alone answers nothing
  const box = h('dialog', { class: 'ask protection', 'aria-label': t('Check your security settings') }, h('h2', { tabindex: '-1', autofocus: true }, t('Check your security settings')), note(why),
    rows.length ? h('div', { class: 'sec' }, ...rows) : null, note(t('Until you answer, strict settings apply: OmniVault locks after 5 minutes at the latest and copies nothing.')),
    h('div', { class: 'buttons' }, button(t('Later'), () => box.close()), button(t('Use strict settings'), () => box.close('no'), s ? {} : { class: 'primary' }),
      s ? button(t('These are my settings'), () => box.close('yes'), { class: 'primary' }) : null));
  box.addEventListener('keydown', (e) => e.stopPropagation());
  const result = await new Promise((resolve) => {
    box.addEventListener('close', () => { box.remove(); resolve(box.returnValue); });
    document.body.append(box);
    box.showModal();
  });
  if (result !== 'yes' && result !== 'no') return;
  if (await attempt(() => invoke('protection_answer', { yes: result === 'yes' }), t('Settings saved')) && result === 'no') settingsDialog();
}

/** Shows the question in an error of the core; a yes is remembered for exactly these values. */
async function answer(err) {
  const m = QUESTION.exec(err);
  if (!m) return false;
  const q = JSON.parse(m[1]);
  const list = (rows) => h('div', { class: 'sec' }, ...rows.map(([k, v]) => h('div', { class: 'row' }, h('span', { class: 'k' }, k), h('span', { class: 'v' }, v))));
  let yes = false;
  if (q.kind === 'http') {
    yes = await ask(t('Connect without encryption?'), t('Connect anyway'), list([[t('Server'), q.server]]),
      note(t('This address starts with http. Everyone in the same network can read and change what is sent, including what opens your vault. Use https if the server offers it. Your answer is remembered for this server; you can withdraw it in the settings.')));
  } else if (q.kind === 'kdf') {
    yes = await ask(t('Weaker protection of your master password'), t('I changed this myself, continue'), list([[t('Before'), q.before], [t('Now'), q.now]]),
      note(t('The server asks for a weaker key derivation than at your last sign-in. If you did not change this in the web vault, cancel: a compromised server could use it to guess your master password.')));
  } else if (q.kind === 'address') {
    yes = await ask(t('Is this your server?'), t('Yes, connect'), list([[t('Account'), q.label], [t('Server'), q.server]]),
      note(t('OmniVault has not confirmed this address yet and could not check it with your offline copy. Compare it before anything about your password is sent there. Your answer is stored encrypted.')));
  } else if (q.kind === 'program' && q.unknown) {
    yes = await ask(t('Start {name}?', { name: q.name }), t('Use this program'), list([[t('Program'), q.value.path]]),
      note(t('OmniVault cannot read yet whether this is the same program as before. It gets access to this account. Continue only if you know the path.')));
  } else if (q.kind === 'program' && q.moved) {
    yes = await ask(t('Another program for {name}', { name: q.name }), t('Use this program'), list([[t('Before'), q.before], [t('Now'), q.value.path]]),
      note(t('OmniVault would start a program from another place than before, and it would get access to this account. Continue only if you installed or moved it yourself.')));
  } else if (q.kind === 'program') {
    yes = await ask(t('Was {name} updated?', { name: q.name }), t('Yes, continue'), list([[t('Program'), q.value.path]]),
      note(t('The file has changed since OmniVault used it last. That is normal after an update. If you do not know of one, cancel and check it first.')));
  } else if (q.kind === 'readers') {
    const rows = q.readers.map((r) => [r.changed ? `${r.name} (${t('changed')})` : r.name, r.fingerprint]);
    yes = await ask(q.changed ? t('The key of a recipient has changed') : t('Check the keys of the recipients'), t('The keys are right, continue'), list(rows),
      note(q.changed ? t('Entries would be encrypted for another key than before. Ask the person whether they have a new key and compare its fingerprint, for example on the phone. If not, cancel: someone else could read the entries.')
        : t('The entries are encrypted for these keys, which come from the server. Compare the fingerprints with the people, for example on the phone. OmniVault remembers the keys and warns if one changes.')));
  }
  if (yes) await window.__TAURI__.core.invoke('approve', { question: q });
  return yes;
}

/** A question above everything else, also above an open dialog. Resolves to whether the user agreed. */
function ask(title, yes, ...body) {
  return new Promise((resolve) => {
    const before = document.activeElement;
    const box = h('dialog', { class: 'ask', 'aria-label': title }, h('h2', null, title), ...body,
      h('div', { class: 'buttons' }, button(t('Cancel'), () => box.close(), { autofocus: true }), button(yes, () => box.close('yes'), { class: 'primary' })));
    box.addEventListener('keydown', (e) => e.stopPropagation()); // the window has shortcuts of its own
    box.addEventListener('close', () => {
      box.remove();
      if (before && before.isConnected) before.focus();
      resolve(box.returnValue === 'yes');
    });
    document.body.append(box);
    box.showModal();
  });
}

/** Closes every question as "no", for example because the vault was locked. */
const closeQuestions = () => { for (const d of document.querySelectorAll('dialog.ask')) d.close(); };

/** Whether a server address is neither encrypted nor on this computer. */
function plainServer(address) {
  try {
    const u = new URL(address.trim());
    return u.protocol === 'http:' && !/^(localhost|.*\.localhost|127(\.\d+){3}|\[::1\])$/.test(u.hostname);
  } catch (_) { return false; }
}

/** A warning that belongs to an address field and shows while it holds an http address. */
function plainNote(input) {
  const el = note(t('http is not encrypted: others in the same network can read and change what is sent. OmniVault asks before it connects.'), { class: 'note warn' });
  const upd = () => { el.hidden = !plainServer(input.value); };
  input.addEventListener('input', upd);
  upd();
  el.update = upd;
  return el;
}

// ---------- texts ----------

/** Translations by language: English text → text. Filled by i18n.js; missing entries stay English. */
const TEXTS = window.OV_TEXTS || {};
let lang = 'en';

function setLanguage(l) {
  const want = l || navigator.language || 'en';
  const base = want.split('-')[0];
  // pt-PT gets the Brazilian texts; traditional Chinese (zh-TW, zh-HK, zh-Hant) stays English rather than simplified
  const near = /^zh-(TW|HK|MO|Hant)/i.test(want) ? null : Object.keys(TEXTS).find((x) => x.split('-')[0] === base);
  lang = TEXTS[want] ? want : near || 'en';
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll('[data-t]')) el.textContent = t(el.dataset.t);
  for (const el of document.querySelectorAll('[data-tp]')) el.placeholder = t(el.dataset.tp);
}

/** Text in the interface language; `{name}` is replaced from `vars`. */
function t(text, vars) {
  if (QUESTION.test(text)) return t('Stopped, because OmniVault has a question first. Start the action by hand to answer it.');
  const own = TEXTS[lang] || {};
  let s = own[text];
  if (!s && !vars) {
    // messages of the core with a number: "…, 4 attempts left" is listed as "…, {n} attempts left"
    const n = /\d+/.exec(text);
    if (n) s = own[text.replace(n[0], '{n}')];
    if (s) return s.replace('{n}', n[0]);
  }
  s = s || text;
  return vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m)) : s;
}

const fmtDate = (d) => (d ? new Date(d).toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' }) : '');
const fmtDay = (d) => (d ? new Date(d).toLocaleDateString(lang) : '');

// ---------- elements ----------

/** Builds an element; children may be nodes or strings (always inserted as text, never as HTML). */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'style') el.style.cssText = v; // set through the object model: the CSP forbids style attributes
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
  return el;
}

const button = (label, onclick, attrs) => h('button', { type: 'button', onclick, ...attrs }, label);
const field = (label, ...input) => h('label', null, label, ...input);
const select = (options, value, attrs) => {
  const s = h('select', attrs, ...options.map(([v, l]) => h('option', { value: v }, l)));
  if (value != null) s.value = String(value);
  return s;
};
function check(label, checked, onchange) {
  const input = h('input', { type: 'checkbox', checked: !!checked, onchange: onchange && ((e) => onchange(e.target.checked)) });
  const row = h('label', { class: 'check' }, input, label);
  row.input = input;
  return row;
}
const section = (title, ...kids) => h('div', { class: 'sec' }, h('h3', null, title), ...kids);
const note = (text, attrs) => h('p', { class: 'note', ...attrs }, text);

/** A button that needs a second click within 4 s. */
function twoStep(label, fn, attrs) {
  const b = h('button', { type: 'button', class: 'danger', ...attrs, onclick: () => {
    if (b.dataset.sure !== '1') {
      b.dataset.sure = '1';
      b.textContent = t('Really?');
      setTimeout(() => { b.dataset.sure = ''; b.textContent = label; }, 4000);
      return;
    }
    fn();
  } }, label);
  return b;
}

let toastTimer = 0;
function toast(text) {
  const el = $('toast');
  el.textContent = t(String(text));
  el.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('on'), Math.max(2600, String(text).length * 60));
}

/** Runs an action and shows its error, if any. Returns whether it worked. */
async function attempt(fn, done) {
  try {
    await fn();
    if (done) toast(done);
    return true;
  } catch (err) {
    toast(err);
    return false;
  }
}

async function fileBase64(f) {
  const buf = new Uint8Array(await f.arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** With "Turn off copying" nothing leaves through the clipboard; the core refuses as well. */
let copyOff = false;
function setCopyOff(off) {
  copyOff = !!off;
  document.documentElement.classList.toggle('nocopy', copyOff);
}
for (const ev of ['copy', 'cut', 'dragstart']) document.addEventListener(ev, (e) => { if (copyOff) e.preventDefault(); }, true);
const copyButton = (label, onclick, attrs) => (copyOff ? null : button(label, onclick, attrs));

async function copyText(text, label) {
  if (copyOff) return toast(t('Copying is turned off in the settings'));
  await attempt(() => invoke('copy_text', { text }), t('{label} copied', { label }));
}

// ---------- dialog ----------

let modalClosed = null;
let modalReturn = null;

function openModal(title, ...body) {
  const wide = body[0] === 'wide';
  if (wide) body.shift();
  if ($('modal').hidden) modalReturn = document.activeElement;
  if (modalClosed) { const f = modalClosed; modalClosed = null; f(); }
  $('modalBox').className = wide ? 'wide' : '';
  $('modalBox').replaceChildren(h('h2', null, title), ...body.filter(Boolean));
  $('modal').hidden = false;
  const first = $('modalBox').querySelector('input:not([type=hidden]):not([readonly]), select, textarea, button');
  if (first) first.focus();
}
function closeModal() {
  $('modal').hidden = true;
  $('modalBox').replaceChildren();
  if (modalClosed) { const f = modalClosed; modalClosed = null; f(); }
  if (modalReturn && modalReturn.isConnected) modalReturn.focus();
  modalReturn = null;
}
/** Runs once when the current dialog closes, however that happens. */
const onModalClose = (f) => { modalClosed = f; };
const closeRow = (...more) => h('div', { class: 'buttons' }, ...more, button(t('Close'), closeModal));
$('modal').addEventListener('mousedown', (e) => { if (e.target === $('modal')) closeModal(); });

/** Keeps Tab inside the open dialog. */
$('modal').addEventListener('keydown', (e) => {
  if (e.key !== 'Tab') return;
  const all = [...$('modalBox').querySelectorAll('button, input, select, textarea, a[href]')].filter((x) => !x.disabled && x.offsetParent !== null);
  if (!all.length) return;
  const edge = e.shiftKey ? all[0] : all[all.length - 1];
  if (document.activeElement === edge) { e.preventDefault(); (e.shiftKey ? all[all.length - 1] : all[0]).focus(); }
});

// ---------- popup menu ----------

function openMenu(x, y, entries) {
  closeMenu();
  const items = entries.filter(Boolean).map(([label, fn]) => h('button', { type: 'button', role: 'menuitem', onclick: () => { closeMenu(); fn(); } }, label));
  const m = h('div', { id: 'menu', role: 'menu' }, ...items);
  document.body.append(m);
  m.style.left = `${Math.max(4, Math.min(x, innerWidth - m.offsetWidth - 4))}px`;
  m.style.top = `${Math.max(4, Math.min(y, innerHeight - m.offsetHeight - 4))}px`;
  m.addEventListener('keydown', (e) => {
    const i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); e.stopPropagation(); items[(i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length].focus(); }
    if (e.key === 'Escape') { e.stopPropagation(); closeMenu(); }
  });
  if (items[0]) items[0].focus();
}
function closeMenu() { const m = $('menu'); if (m) m.remove(); }
document.addEventListener('mousedown', (e) => { if ($('menu') && !$('menu').contains(e.target)) closeMenu(); });
window.addEventListener('blur', closeMenu);
