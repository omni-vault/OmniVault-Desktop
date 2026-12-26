'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);

/** Builds an element; children may be nodes or strings (always inserted as text, never as HTML). */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
  return el;
}

let toastTimer = 0;
function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('on'), 2600);
}

// ---------- item types ----------

const BRANDS = ['', 'Visa', 'Mastercard', 'American Express', 'Discover', 'Diners Club', 'JCB', 'Maestro', 'UnionPay', 'RuPay', 'Other'];
const MONTHS = ['', ...Array.from({ length: 12 }, (_, i) => String(i + 1))];
const TYPES = {
  1: { key: 'login', label: 'Login', badge: 'LG', fields: [['username', 'User name'], ['password', 'Password', { secret: true, gen: true }], ['totp', 'Authenticator key', { secret: true }]] },
  2: { key: null, label: 'Note', badge: 'NT', fields: [] },
  3: { key: 'card', label: 'Card', badge: 'CD', fields: [['cardholderName', 'Cardholder name'], ['brand', 'Brand', { select: BRANDS }], ['number', 'Number', { secret: true }], ['expMonth', 'Expiry month', { select: MONTHS }], ['expYear', 'Expiry year'], ['code', 'Security code', { secret: true }]] },
  4: { key: 'identity', label: 'Identity', badge: 'ID', fields: [['title', 'Title'], ['firstName', 'First name'], ['middleName', 'Middle name'], ['lastName', 'Last name'], ['username', 'User name'], ['company', 'Company'], ['email', 'E-mail'], ['phone', 'Phone'], ['address1', 'Address 1'], ['address2', 'Address 2'], ['address3', 'Address 3'], ['city', 'City'], ['state', 'State'], ['postalCode', 'Postal code'], ['country', 'Country'], ['ssn', 'Social security number', { secret: true }], ['passportNumber', 'Passport number', { secret: true }], ['licenseNumber', 'License number', { secret: true }]] },
  5: { key: 'sshKey', label: 'SSH key', badge: 'SK', fields: [['privateKey', 'Private key', { secret: true, multiline: true }], ['publicKey', 'Public key', { multiline: true }], ['keyFingerprint', 'Fingerprint']] },
};
const FIELD_TYPES = [[0, 'Text'], [1, 'Hidden'], [2, 'Checkbox']];

/** Names like "--" or empty ones are placeholders: show the site or the user name instead. */
function displayTitle(i) {
  const raw = (i.title || '').trim();
  if (raw && !/^[-–—_.\s]+$/.test(raw)) return raw;
  try { if (i.uri) return new URL(/^[a-z]+:\/\//i.test(i.uri) ? i.uri : `https://${i.uri}`).hostname || raw; } catch (_) { /* not a URL */ }
  return i.subtitle || raw || '(no name)';
}

// ---------- state ----------

const S = { view: 'all', query: '', items: [], counts: {}, folders: [], online: true, selected: null, detail: null, mode: 'view', totpTimer: 0, account: null, accounts: [], saved: [], adding: false };

// ---------- calls, with the master-password prompt for protected items ----------

async function inv(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (err) {
    if (String(err) === 'reprompt' && (await askMaster(args && args.id))) return invoke(cmd, args);
    throw err;
  }
}

function askMaster(itemId) {
  return new Promise((resolve) => {
    const input = h('input', { type: 'password', autocomplete: 'off', 'aria-label': 'Master password' });
    const msg = h('p', { class: 'note' });
    const ok = h('button', { class: 'primary', type: 'submit' }, 'Continue');
    const form = h('form', {
      onsubmit: async (e) => {
        e.preventDefault();
        ok.disabled = true;
        msg.textContent = 'Checking …';
        try {
          await invoke('verify_master', { password: input.value, id: itemId || null });
          input.value = '';
          closeModal();
          resolve(true);
        } catch (err) {
          msg.textContent = String(err);
          ok.disabled = false;
        }
      },
    }, h('p', { class: 'muted' }, 'This item asks for your master password.'), input, msg,
    h('div', { class: 'buttons' }, h('button', { type: 'button', onclick: () => { closeModal(); resolve(false); } }, 'Cancel'), ok));
    openModal('Master password', form);
    input.focus();
  });
}

// ---------- modal ----------

function openModal(title, ...body) {
  $('modalBox').replaceChildren(h('h2', null, title), ...body);
  $('modal').hidden = false;
}
function closeModal() {
  $('modal').hidden = true;
  $('modalBox').replaceChildren();
}
$('modal').addEventListener('mousedown', (e) => { if (e.target === $('modal')) closeModal(); });

// ---------- sign-in ----------

const form = $('unlock');
const password = $('password');
const code = $('code');
let provider = null;

const acctSelect = $('acct');

/** Fills the account chooser of the sign-in form with the saved accounts that are not open yet. */
async function fillAccounts(preferKey) {
  S.saved = await invoke('saved_accounts');
  const free = S.saved.filter((a) => !a.unlocked);
  $('acctRow').hidden = free.length === 0;
  acctSelect.replaceChildren(...free.map((a) => h('option', { value: a.key }, `${a.email} · ${a.server}`)), h('option', { value: '' }, 'Another account …'));
  const pick = free.find((a) => a.key === preferKey) || free[0];
  acctSelect.value = pick ? pick.key : '';
  applyAccount();
}

function applyAccount() {
  const a = S.saved.find((x) => x.key === acctSelect.value);
  $('server').value = a ? a.server : '';
  $('email').value = a ? a.email : '';
  password.value = '';
  resetSecondFactor();
}
acctSelect.addEventListener('change', () => { applyAccount(); focusForm(); });

async function startAdd(preferKey) {
  S.adding = true;
  await fillAccounts(preferKey);
  showLocked(false);
}

$('cancelAdd').addEventListener('click', () => { S.adding = false; password.value = ''; resetSecondFactor(); $('error').textContent = ''; refresh(); });

function focusForm() {
  (provider !== null ? code : [$('server'), $('email'), password].find((f) => !f.value) || password).focus();
}

function showLocked(locked) {
  const showForm = locked || S.adding;
  form.hidden = !showForm;
  $('app').hidden = showForm;
  $('cancelAdd').hidden = !S.adding || locked;
  if (showForm) {
    closeModal();
    clearInterval(S.totpTimer);
    S.detail = null;
    focusForm();
  }
}

function resetSecondFactor() {
  provider = null;
  $('codeRow').hidden = true;
  $('resend').hidden = true;
  code.value = '';
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const go = $('go');
  go.disabled = true;
  $('error').textContent = 'Unlocking …';
  let done = false;
  try {
    const r = await invoke('unlock', { server: $('server').value, email: $('email').value, password: password.value, provider, token: provider === null ? null : code.value });
    if (r.status === 'twofactor') {
      provider = r.providers.includes('0') ? 0 : r.providers.includes('1') ? 1 : null;
      if (provider === null) {
        $('error').textContent = `Second factor type not supported yet (${r.providers.join(', ')})`;
      } else {
        $('codeRow').hidden = false;
        $('resend').hidden = provider !== 1;
        $('error').textContent = provider === 0 ? 'Enter the code from your authenticator app.' : 'A code was sent to your e-mail.';
        code.focus();
      }
      return;
    }
    done = true;
    resetSecondFactor();
    $('error').textContent = '';
    S.adding = false;
    S.view = 'all';
    S.account = null;
    S.query = '';
    $('q').value = '';
    await refresh();
    if (r.offline) toast('Offline: showing the last synced vault (read-only)');
    else if (r.skipped) toast(`${r.skipped} items could not be read`);
  } catch (err) {
    $('error').textContent = String(err);
    if (provider !== null) code.value = '';
  } finally {
    go.disabled = false;
    if (done || provider === null) password.value = '';
  }
});

$('resend').addEventListener('click', async () => {
  try {
    await invoke('resend_code', { server: $('server').value, email: $('email').value, password: password.value });
    $('error').textContent = 'Code sent again.';
  } catch (err) {
    $('error').textContent = String(err);
  }
});

async function lockNow() {
  await invoke('lock');
  S.adding = false;
  S.account = null;
  resetSecondFactor();
  password.value = '';
  await fillAccounts();
  await refresh();
}

async function lockAccount(key) {
  await invoke('lock_account', { key });
  if (S.account === key) S.account = null;
  await refresh();
}

// ---------- navigation and list ----------

function navButton(view, label, count) {
  return h('button', { class: S.view === view ? 'on' : '', onclick: () => setView(view) }, h('span', null, label), count != null ? h('span', { class: 'count' }, count) : null);
}

function accountLabel(key) {
  const a = S.accounts.find((x) => x.key === key);
  return a ? a.email : '';
}

function setAccount(key) {
  S.account = S.account === key ? null : key;
  S.view = 'all';
  S.selected = null;
  S.detail = null;
  refresh();
}

function accountRows() {
  const open = S.accounts.map((a) => h('div', { class: `acctrow${S.account === a.key ? ' on' : ''}` },
    h('button', { class: 'name', title: `${a.email} · ${a.server}${a.online ? '' : ' (offline)'}`, onclick: () => setAccount(a.key) }, h('span', { class: 'ell' }, a.email), h('span', { class: 'count' }, a.count)),
    h('button', { class: 'small', title: 'Lock this account', onclick: () => lockAccount(a.key) }, 'Lock')));
  const locked = S.saved.filter((a) => !a.unlocked).map((a) => h('div', { class: 'acctrow locked' },
    h('button', { class: 'name', title: 'Unlock this account', onclick: () => startAdd(a.key) }, h('span', { class: 'ell' }, a.email), h('span', { class: 'count' }, 'locked'))));
  return [...open, ...locked];
}

function renderNav() {
  const c = S.counts;
  const nav = $('nav');
  const many = S.accounts.length > 1 && !S.account;
  nav.replaceChildren(
    h('div', { class: 'group' }, h('span', null, 'Accounts'), h('button', { class: 'small', title: 'Add account', onclick: () => startAdd() }, '+')),
    ...accountRows(),
    h('div', { class: 'group' }, 'Vault'),
    navButton('all', 'All items', c.all),
    navButton('favorites', 'Favorites', c.favorites),
    h('div', { class: 'group' }, 'Types'),
    ...[1, 3, 4, 2, 5].map((t) => navButton(`type:${t}`, TYPES[t].label, c[`type${t}`])),
    h('div', { class: 'group' }, h('span', null, 'Folders'), S.online ? h('button', { class: 'small', title: 'New folder', onclick: () => folderDialog(null) }, '+') : null),
    ...S.folders.map((f) => navButton(`folder:${f.id}`, many ? `${f.name} · ${accountLabel(f.account)}` : f.name, f.count)),
    navButton('nofolder', 'No folder', c.nofolder),
    h('div', { class: 'group' }, 'More'),
    navButton('trash', 'Trash', c.trash),
    h('button', { onclick: showReport }, 'Reports'),
    h('button', { onclick: () => generatorDialog(null) }, 'Generator'),
    h('button', { onclick: transferDialog }, 'Import / Export'),
    h('button', { onclick: settingsDialog }, 'Settings'),
    h('button', { onclick: lockNow }, S.accounts.length > 1 ? 'Lock all' : 'Lock'),
  );
  const sel = $('viewSelect');
  const opts = [['all', 'All items'], ['favorites', 'Favorites'], ...[1, 3, 4, 2, 5].map((t) => [`type:${t}`, TYPES[t].label]), ...S.folders.map((f) => [`folder:${f.id}`, many ? `${f.name} · ${accountLabel(f.account)}` : f.name]), ['nofolder', 'No folder'], ['trash', 'Trash']];
  sel.replaceChildren(...opts.map(([v, l]) => h('option', { value: v, selected: v === S.view }, l)));
}
$('viewSelect').addEventListener('change', (e) => setView(e.target.value));

function setView(v) {
  S.view = v;
  S.selected = null;
  S.detail = null;
  refresh();
}

function renderList() {
  const rows = S.items.map((i) => h('li', { class: i.id === S.selected ? 'on' : '', role: 'option', 'data-id': i.id, onclick: () => select(i.id) },
    h('span', { class: 'badge' }, (TYPES[i.type] || {}).badge || '?'),
    h('span', { class: 'main' }, h('span', { class: 'title' }, displayTitle(i)), h('span', { class: 'sub' }, i.subtitle || ''),
      S.accounts.length > 1 && !S.account ? h('span', { class: 'acct' }, accountLabel(i.account)) : null),
    i.favorite ? h('span', { class: 'star', title: 'Favorite' }, '★') : null));
  $('list').replaceChildren(...rows);
  $('count').textContent = `${S.items.length} ${S.items.length === 1 ? 'item' : 'items'}${S.online ? '' : ' · offline, read-only'}`;
}

async function refresh() {
  const res = await invoke('list_items', { query: S.query, view: S.view, account: S.account });
  showLocked(res.locked);
  if (res.locked) return;
  S.saved = await invoke('saved_accounts');
  S.accounts = res.accounts || [];
  if (S.account && !S.accounts.some((a) => a.key === S.account)) S.account = null;
  S.items = res.items;
  S.counts = res.counts || {};
  S.folders = res.folders || [];
  S.online = res.online !== false;
  if (S.view.startsWith('folder:') && !S.folders.some((f) => `folder:${f.id}` === S.view)) S.view = 'all';
  renderNav();
  renderList();
  if (S.selected && !S.items.some((i) => i.id === S.selected)) {
    S.selected = null;
    S.detail = null;
  }
  renderDetail();
}

$('q').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || !S.items.length) return;
  const it = S.items.find((i) => i.id === S.selected) || S.items[0];
  if (it.type === 1 && S.view !== 'trash') { e.preventDefault(); autotype(it.id); }
});

$('q').addEventListener('input', (e) => {
  S.query = e.target.value;
  refresh();
});

async function select(id) {
  S.selected = id;
  S.mode = 'view';
  $('app').classList.add('detail-open');
  renderList();
  await loadDetail();
}

async function loadDetail() {
  clearInterval(S.totpTimer);
  if (!S.selected) { S.detail = null; return renderDetail(); }
  try {
    S.detail = await inv('get_item', { id: S.selected });
  } catch (err) {
    S.detail = null;
    toast(String(err));
    S.selected = null;
    renderList();
  }
  renderDetail();
}

// ---------- detail: view ----------

async function copy(id, path, label) {
  try {
    await inv('copy_field', { id, path });
    const s = (await invoke('settings_get')).clipboardSecs;
    toast(`${label} copied${s ? `, clears in ${s} s` : ''}`);
  } catch (err) {
    toast(String(err));
  }
}

function valueRow(label, value, { secret, id, path, mono, url } = {}) {
  if (value === '' || value == null) return null;
  const v = h('span', { class: 'v' + (mono || secret ? ' mono' : '') + (secret ? ' masked' : '') }, secret ? '••••••••••' : value);
  let shown = !secret;
  const acts = h('span', { class: 'acts' });
  if (secret) {
    acts.append(h('button', { class: 'small', onclick: (e) => { shown = !shown; v.textContent = shown ? value : '••••••••••'; v.classList.toggle('masked', !shown ? true : false); e.target.textContent = shown ? 'Hide' : 'Show'; } }, 'Show'));
  }
  if (url) acts.append(h('button', { class: 'small', onclick: () => invoke('open_url', { url: value }).catch((err) => toast(String(err))) }, 'Open'));
  if (path) acts.append(h('button', { class: 'small', onclick: () => copy(id, path, label) }, 'Copy'));
  return h('div', { class: 'row' }, h('span', { class: 'k' }, label), v, acts);
}

function totpRow(d) {
  const codeEl = h('span', { class: 'totp' }, '······');
  const bar = h('i');
  const row = h('div', { class: 'row' }, h('span', { class: 'k' }, 'One-time code'), h('span', { class: 'v' }, codeEl, h('div', { class: 'bar' }, bar)), h('span', { class: 'acts' }, h('button', { class: 'small', onclick: () => copy(d.id, 'totp', 'Code') }, 'Copy')));
  let remaining = 0;
  const load = async () => {
    try {
      const r = await inv('totp_code', { id: d.id });
      codeEl.textContent = r.code.replace(/^(\d{3})(\d+)$/, '$1 $2');
      remaining = r.remaining;
    } catch (err) {
      codeEl.textContent = 'invalid key';
      clearInterval(S.totpTimer);
    }
  };
  load();
  S.totpTimer = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) load();
    bar.style.width = `${Math.max(0, Math.min(100, (remaining / 30) * 100))}%`;
  }, 1000);
  return row;
}

function renderDetail() {
  const el = $('detail');
  clearInterval(S.totpTimer);
  const d = S.detail;
  if (!d) {
    el.replaceChildren(h('p', { class: 'empty' }, S.items.length ? 'Select an item' : 'Nothing here'));
    $('app').classList.remove('detail-open');
    return;
  }
  if (S.mode === 'edit') return renderEdit(d);
  const t = TYPES[d.type] || TYPES[2];
  const folder = S.folders.find((f) => f.id === d.folderId);
  const kids = [h('div', { class: 'head' },
    h('button', { class: 'back', onclick: () => { S.selected = null; S.detail = null; $('app').classList.remove('detail-open'); renderList(); renderDetail(); } }, '‹'),
    h('h2', null, ((d.name || '').trim() && !/^[-–—_.\s]+$/.test(d.name.trim())) ? d.name : ((S.items.find((x) => x.id === d.id) || {}).title !== undefined ? displayTitle(S.items.find((x) => x.id === d.id)) : (d.name || '(no name)'))),
    d.type === 1 && !d.deleted ? h('button', { title: 'Type user name, Tab and password into the window you were in before (Enter in the search box does this for the first match)', onclick: () => autotype(d.id) }, 'Auto-type') : null,
    S.online && !d.deleted ? h('button', { title: 'Favorite', onclick: toggleFavorite }, d.favorite ? '★' : '☆') : null,
    S.online && !d.deleted ? h('button', { onclick: () => { S.mode = 'edit'; renderDetail(); } }, 'Edit') : null)];
  const sec = d[t.key] || {};
  const rows = t.fields.map(([f, label, o]) => valueRow(label, sec[f], { secret: o && o.secret && f !== 'totp', id: d.id, path: t.key ? `${t.key}.${f}` : null, mono: o && o.multiline }));
  const main = rows.filter(Boolean);
  if (d.type === 1 && sec.totp) main.push(totpRow(d));
  const totpIdx = main.findIndex((r) => r && r.firstChild && r.firstChild.textContent === 'Authenticator key');
  if (totpIdx >= 0) main.splice(totpIdx, 1); // the live code replaces the raw key row
  if (main.length) kids.push(h('div', { class: 'sec' }, h('h3', null, t.label), ...main));
  if (d.type === 1 && (sec.uris || []).length) kids.push(h('div', { class: 'sec' }, h('h3', null, 'Websites'), ...sec.uris.map((u, i) => valueRow(i ? '' : 'Address', u, { url: /^https?:\/\//i.test(u) }))));
  if (d.type === 1 && sec.passkeys) kids.push(h('div', { class: 'sec' }, h('h3', null, 'Passkeys'), h('div', { class: 'row' }, h('span', { class: 'v muted' }, `${sec.passkeys} passkey${sec.passkeys > 1 ? 's' : ''} stored with this login (managed in the browser extension)`))));
  if (d.notes) kids.push(h('div', { class: 'sec' }, h('h3', null, 'Notes'), valueRow('Notes', d.notes, { id: d.id, path: 'notes' })));
  if ((d.fields || []).length) {
    kids.push(h('div', { class: 'sec' }, h('h3', null, 'Custom fields'), ...d.fields.map((f, i) => f.type === 2
      ? h('div', { class: 'row' }, h('span', { class: 'k' }, f.name), h('span', { class: 'v' }, f.value === 'true' ? '☑ Yes' : '☐ No'))
      : valueRow(f.name || 'Field', f.value, { secret: f.type === 1, id: d.id, path: `field.${i}` }))));
  }
  kids.push(attachmentsSection(d));
  if ((d.history || []).length) {
    kids.push(h('div', { class: 'sec' }, h('h3', null, 'Password history'), ...d.history.slice().reverse().map((x) => {
      const when = x.lastUsedDate ? new Date(x.lastUsedDate).toLocaleDateString() : '';
      return valueRow(when || 'Earlier', x.password, { secret: true });
    })));
  }
  const meta = [folder ? `Folder: ${folder.name}` : null, d.organization ? 'Shared (organization)' : null, d.revisionDate ? `Changed ${new Date(d.revisionDate).toLocaleString()}` : null].filter(Boolean);
  if (meta.length) kids.push(h('p', { class: 'note' }, meta.join(' · ')));
  if (S.online) {
    kids.push(h('div', { class: 'actions' }, ...(d.deleted
      ? [h('button', { onclick: () => act(() => invoke('restore_item', { id: d.id }), 'Restored') }, 'Restore'), twoStep('Delete permanently', () => act(() => invoke('purge_item', { id: d.id }), 'Deleted'))]
      : [twoStep('Move to trash', () => act(() => inv('delete_item', { id: d.id }), 'Moved to trash'))])));
  }
  el.replaceChildren(...kids.filter(Boolean));
}

/** A button that needs a second click within 4 s (no modal dialog needed). */
function twoStep(label, fn) {
  const b = h('button', { class: 'danger', onclick: () => {
    if (b.textContent !== 'Really?') {
      b.textContent = 'Really?';
      setTimeout(() => { b.textContent = label; }, 4000);
      return;
    }
    fn();
  } }, label);
  return b;
}

async function act(fn, done) {
  try {
    await fn();
    S.selected = null;
    S.detail = null;
    toast(done);
    await refresh();
  } catch (err) {
    toast(String(err));
  }
}

async function autotype(id) {
  try {
    await inv('autotype', { id, mode: 'both', enter: true });
  } catch (err) {
    toast(String(err));
  }
}

async function toggleFavorite() {
  const d = { ...S.detail, favorite: !S.detail.favorite };
  try {
    await inv('save_item', { id: d.id, item: d });
    await refresh();
    await loadDetail();
  } catch (err) {
    toast(String(err));
  }
}

function attachmentsSection(d) {
  const list = d.attachments || [];
  if (!list.length && !(S.online && !d.deleted)) return null;
  const rows = list.map((a) => h('div', { class: 'row' }, h('span', { class: 'v' }, a.fileName, h('span', { class: 'muted' }, a.sizeName ? `  ${a.sizeName}` : '')),
    h('span', { class: 'acts' }, h('button', { class: 'small', onclick: async () => {
      try { toast(`Saved to ${await inv('attachment_download', { id: d.id, attachment: a.id })}`); } catch (err) { toast(String(err)); }
    } }, 'Download'))));
  let add = null;
  if (S.online && !d.deleted) {
    const file = h('input', { type: 'file', hidden: true, onchange: async () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > 20 * 1024 * 1024) return toast('Files up to 20 MB can be added here');
      try {
        const buf = new Uint8Array(await f.arrayBuffer());
        let bin = '';
        for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
        await inv('attachment_add', { id: d.id, name: f.name, data: btoa(bin) });
        toast('File added');
        await refresh();
        await loadDetail();
      } catch (err) { toast(String(err)); }
    } });
    add = h('div', { class: 'row' }, h('button', { class: 'small', onclick: () => file.click() }, 'Add file …'), file);
  }
  return h('div', { class: 'sec' }, h('h3', null, 'Attachments'), ...rows, add);
}

// ---------- detail: edit ----------

function newItem(type) {
  const t = TYPES[type];
  const item = { type, name: '', notes: '', favorite: false, folderId: S.view.startsWith('folder:') ? S.view.slice(7) : null, fields: [], editable: true };
  if (t.key) item[t.key] = Object.fromEntries(t.fields.map(([f]) => [f, '']));
  if (type === 1) item.login.uris = [''];
  S.selected = null;
  S.detail = item;
  S.mode = 'edit';
  $('app').classList.add('detail-open');
  renderList();
  renderDetail();
}

function renderEdit(d) {
  const t = TYPES[d.type] || TYPES[2];
  const refs = {};
  const field = (key, label, value, o = {}) => {
    let input;
    if (o.select) input = h('select', null, ...o.select.map((x) => h('option', { value: x, selected: x === value }, x || '—')));
    else if (o.multiline) input = h('textarea', { spellcheck: 'false' }, value || '');
    else input = h('input', { value: value || '', type: o.secret ? 'password' : 'text', spellcheck: 'false', autocomplete: 'off' });
    refs[key] = input;
    const extras = [];
    if (o.secret && !o.multiline) extras.push(h('button', { type: 'button', onclick: () => { input.type = input.type === 'password' ? 'text' : 'password'; } }, 'Show'));
    if (o.gen) extras.push(h('button', { type: 'button', onclick: () => generatorDialog((pw) => { input.value = pw; input.type = 'text'; }) }, 'Generate'));
    return h('label', null, label, extras.length ? h('span', { class: 'inline' }, input, ...extras) : input);
  };
  const sec = d[t.key] || {};
  const name = h('input', { value: d.name || '', required: true, spellcheck: 'false' });
  const online = S.accounts.filter((a) => a.online);
  const folderOf = S.folders.find((f) => f.id === d.folderId);
  let account = d.id ? d.account : (folderOf && folderOf.account) || (online.some((a) => a.key === S.account) ? S.account : (online[0] || {}).key);
  const folder = h('select');
  const fillFolders = () => folder.replaceChildren(h('option', { value: '' }, 'No folder'), ...S.folders.filter((f) => f.account === account).map((f) => h('option', { value: f.id, selected: f.id === d.folderId }, f.name)));
  fillFolders();
  const acctSel = !d.id && online.length > 1 ? h('select', { onchange: (e) => { account = e.target.value; d.folderId = null; fillFolders(); } }, ...online.map((a) => h('option', { value: a.key, selected: a.key === account }, a.email))) : null;
  const fav = h('input', { type: 'checkbox', checked: !!d.favorite });
  const notes = h('textarea', null, d.notes || '');
  const uris = (sec.uris && sec.uris.length ? sec.uris : ['']).slice();
  const uriBox = h('div', { class: 'edit' });
  const drawUris = () => uriBox.replaceChildren(...uris.map((u, i) => h('div', { class: 'inline' }, h('input', { value: u, placeholder: 'https://', spellcheck: 'false', oninput: (e) => { uris[i] = e.target.value; } }), h('button', { type: 'button', onclick: () => { uris.splice(i, 1); drawUris(); } }, '−'))), h('button', { type: 'button', class: 'small', onclick: () => { uris.push(''); drawUris(); } }, 'Add address'));
  drawUris();
  const custom = (d.fields || []).map((f) => ({ ...f }));
  const customBox = h('div', { class: 'edit' });
  const drawCustom = () => customBox.replaceChildren(...custom.map((f, i) => h('div', { class: 'fieldrow' },
    h('input', { value: f.name, placeholder: 'Name', oninput: (e) => { f.name = e.target.value; } }),
    f.type === 2 ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: f.value === 'true', onchange: (e) => { f.value = e.target.checked ? 'true' : 'false'; } }), 'Yes')
      : h('input', { value: f.value, type: f.type === 1 ? 'password' : 'text', placeholder: 'Value', oninput: (e) => { f.value = e.target.value; } }),
    h('select', { onchange: (e) => { f.type = Number(e.target.value); if (f.type === 2) f.value = 'false'; drawCustom(); } }, ...FIELD_TYPES.map(([v, l]) => h('option', { value: v, selected: v === f.type }, l))),
    h('button', { type: 'button', onclick: () => { custom.splice(i, 1); drawCustom(); } }, '−'))), h('button', { type: 'button', class: 'small', onclick: () => { custom.push({ name: '', value: '', type: 0 }); drawCustom(); } }, 'Add field'));
  drawCustom();
  const err = h('p', { class: 'note', role: 'alert' });
  const save = h('button', { class: 'primary', type: 'submit' }, 'Save');
  const typeFields = t.fields.map(([f, label, o]) => field(f, label, sec[f], o || {}));
  const form = h('form', { class: 'edit', onsubmit: async (e) => {
    e.preventDefault();
    const item = { ...d, name: name.value, notes: notes.value, favorite: fav.checked, folderId: folder.value || null, fields: custom };
    if (t.key) item[t.key] = { ...sec, ...Object.fromEntries(t.fields.map(([f]) => [f, refs[f].value])) };
    if (d.type === 1) item.login.uris = uris.filter(Boolean);
    save.disabled = true;
    err.textContent = 'Saving …';
    try {
      const id = await inv('save_item', { id: d.id || null, item, account: account || null });
      S.selected = id || d.id;
      S.mode = 'view';
      await refresh();
      await loadDetail();
      toast('Saved');
    } catch (ex) {
      err.textContent = String(ex);
      save.disabled = false;
    }
  } },
  h('div', { class: 'head' }, h('h2', null, d.id ? `Edit ${t.label.toLowerCase()}` : `New ${t.label.toLowerCase()}`)),
  h('label', null, 'Name', name), ...typeFields,
  d.type === 1 ? h('label', null, 'Websites', uriBox) : null,
  h('label', null, 'Notes', notes),
  h('label', null, 'Custom fields', customBox),
  acctSel ? h('label', null, 'Account', acctSel) : null,
  h('div', { class: 'grid' }, h('label', null, 'Folder', folder), h('label', { class: 'check' }, fav, 'Favorite')),
  err,
  h('div', { class: 'actions' }, save, h('button', { type: 'button', onclick: () => { S.mode = 'view'; if (!d.id) { S.detail = null; $('app').classList.remove('detail-open'); } renderDetail(); } }, 'Cancel')));
  $('detail').replaceChildren(form);
  name.focus();
}

// ---------- new-item menu ----------

$('new').addEventListener('click', () => {
  if (!S.online) return toast('Offline: the vault is read-only');
  openModal('New item', h('div', { class: 'actions' }, ...[1, 3, 4, 2, 5].map((t) => h('button', { onclick: () => { closeModal(); newItem(t); } }, TYPES[t].label))));
});

// ---------- folders ----------

function folderDialog(folder) {
  const online = S.accounts.filter((a) => a.online);
  const acctSel = !folder && !S.account && online.length > 1 ? h('select', { 'aria-label': 'Account' }, ...online.map((a) => h('option', { value: a.key }, a.email))) : null;
  const input = h('input', { value: folder ? folder.name : '', spellcheck: 'false', 'aria-label': 'Folder name' });
  const msg = h('p', { class: 'note' });
  const f = h('form', { onsubmit: async (e) => {
    e.preventDefault();
    try {
      await invoke('folder_save', { id: folder ? folder.id : null, name: input.value, account: folder ? null : (acctSel ? acctSel.value : S.account) });
      closeModal();
      await refresh();
    } catch (err) { msg.textContent = String(err); }
  } }, acctSel, input, msg, h('div', { class: 'buttons' },
    folder ? twoStep('Delete', async () => { try { await invoke('folder_delete', { id: folder.id }); closeModal(); if (S.view === `folder:${folder.id}`) S.view = 'all'; await refresh(); } catch (err) { msg.textContent = String(err); } }) : null,
    h('button', { type: 'button', onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', type: 'submit' }, 'Save')));
  openModal(folder ? 'Rename folder' : 'New folder', f);
  input.focus();
}

// ---------- generator ----------

function generatorDialog(onUse) {
  const out = h('input', { readonly: true, class: 'mono', 'aria-label': 'Generated password' });
  const opt = { length: 20, lower: true, upper: true, digits: true, symbols: true, ambiguous: false, words: 5, separator: '-', capitalize: true, number: false };
  let mode = 'password';
  const box = h('div', { class: 'edit' });
  const check = (k, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: opt[k], onchange: (e) => { opt[k] = e.target.checked; gen(); } }), label);
  const num = (k, label, min, max) => h('label', null, `${label}: ${opt[k]}`, h('input', { type: 'range', min, max, value: opt[k], oninput: (e) => { opt[k] = Number(e.target.value); e.target.parentNode.firstChild.textContent = `${label}: ${opt[k]}`; gen(); } }));
  const draw = () => box.replaceChildren(
    h('div', { class: 'actions' }, h('button', { class: mode === 'password' ? 'primary' : '', onclick: () => { mode = 'password'; draw(); gen(); } }, 'Password'), h('button', { class: mode === 'passphrase' ? 'primary' : '', onclick: () => { mode = 'passphrase'; draw(); gen(); } }, 'Passphrase')),
    ...(mode === 'password'
      ? [num('length', 'Length', 8, 64), check('lower', 'a–z'), check('upper', 'A–Z'), check('digits', '0–9'), check('symbols', '!@#$%'), check('ambiguous', 'Allow look-alike characters (0 O 1 l I)')]
      : [num('words', 'Words', 3, 12), h('label', null, 'Separator', h('input', { value: opt.separator, maxlength: 3, oninput: (e) => { opt.separator = e.target.value; gen(); } })), check('capitalize', 'Capitalize'), check('number', 'Add a number')]));
  async function gen() {
    try {
      out.value = mode === 'password'
        ? await invoke('generate_password', { options: { length: opt.length, lower: opt.lower, upper: opt.upper, digits: opt.digits, symbols: opt.symbols, ambiguous: opt.ambiguous } })
        : await invoke('generate_passphrase', { options: { words: opt.words, separator: opt.separator, capitalize: opt.capitalize, number: opt.number } });
    } catch (err) { out.value = ''; toast(String(err)); }
  }
  draw();
  openModal('Generator', out, box, h('div', { class: 'buttons' },
    h('button', { onclick: gen }, 'Regenerate'),
    h('button', { onclick: async () => { await navigator.clipboard.writeText(out.value).catch(() => {}); toast('Copied'); } }, 'Copy'),
    onUse ? h('button', { class: 'primary', onclick: () => { onUse(out.value); closeModal(); } }, 'Use') : h('button', { onclick: closeModal }, 'Close')));
  gen();
}

// ---------- reports and settings ----------

async function showReport() {
  try {
    const r = await inv('report', { account: S.account });
    const group = (title, hint, items) => h('div', { class: 'sec' }, h('h3', null, `${title} (${items.length})`),
      items.length ? items.map((i) => h('button', { class: 'report-item', onclick: () => { closeModal(); S.view = 'all'; S.query = ''; $('q').value = ''; refresh().then(() => select(i.id)); } }, i.title || '(no name)')) : h('p', { class: 'note' }, hint));
    openModal('Reports',
      group('Weak passwords', 'None found.', r.weak),
      h('div', { class: 'sec' }, h('h3', null, `Reused passwords (${r.reused.length} groups)`), r.reused.length ? r.reused.map((g) => h('div', { class: 'row' }, h('span', { class: 'v' }, g.map((i) => i.title).join(', ')))) : h('p', { class: 'note' }, 'None found.')),
      group('Unsecured websites (http)', 'None found.', r.unsecured),
      group('Logins without a one-time code', 'All logins with a website have one.', r.withoutTotp),
      h('p', { class: 'note' }, 'Checked on this computer only; passwords never leave it. Breach checks are not included.'),
      h('div', { class: 'buttons' }, h('button', { onclick: closeModal }, 'Close')));
  } catch (err) { toast(String(err)); }
}

function transferDialog() {
  const accts = S.accounts;
  const acctSel = accts.length > 1 ? h('select', { 'aria-label': 'Account' }, ...accts.map((a) => h('option', { value: a.key, selected: a.key === (S.account || accts[0].key) }, a.email))) : null;
  const chosen = () => (acctSel ? acctSel.value : (accts[0] || {}).key) || null;
  const msg = h('p', { class: 'note', role: 'status' });
  const file = h('input', { type: 'file', accept: '.json,.csv,application/json,text/csv', 'aria-label': 'File to import' });
  const doImport = h('button', { onclick: async () => {
    const f = file.files[0];
    if (!f) return (msg.textContent = 'Choose a Bitwarden JSON or CSV export first.');
    if (!(S.accounts.find((a) => a.key === chosen()) || {}).online) return (msg.textContent = 'Offline: the vault is read-only.');
    msg.textContent = 'Importing …';
    try {
      const r = await invoke('import_data', { text: await f.text(), account: chosen() });
      msg.textContent = `${r.imported} items imported${r.failed ? `, ${r.failed} failed` : ''}.`;
      file.value = '';
      await refresh();
    } catch (err) { msg.textContent = String(err); }
  } }, 'Import');
  const pw = h('input', { type: 'password', autocomplete: 'off', placeholder: 'Master password', 'aria-label': 'Master password' });
  const fmt = h('select', null, h('option', { value: 'json' }, 'JSON (all item types)'), h('option', { value: 'csv' }, 'CSV (logins and notes)'));
  const doExport = h('button', { class: 'danger', onclick: async () => {
    msg.textContent = 'Exporting …';
    try {
      const path = await invoke('export_vault', { password: pw.value, format: fmt.value, account: chosen() });
      pw.value = '';
      msg.textContent = `Saved to ${path}`;
    } catch (err) { msg.textContent = String(err); }
  } }, 'Export');
  openModal('Import / Export',
    acctSel ? h('label', null, 'Account', acctSel) : null,
    h('div', { class: 'sec' }, h('h3', null, 'Import'), h('div', { class: 'row' }, file, doImport), h('p', { class: 'note' }, 'Bitwarden JSON (unencrypted) or CSV. Items are added; nothing is overwritten.')),
    h('div', { class: 'sec' }, h('h3', null, 'Export'), h('div', { class: 'row' }, fmt), h('div', { class: 'row' }, pw, doExport),
      h('p', { class: 'note' }, 'Warning: the file contains all passwords in plain text. Keep it safe and delete it after use.')),
    msg, h('div', { class: 'buttons' }, h('button', { onclick: closeModal }, 'Close')));
}

async function settingsDialog() {
  const s = await invoke('settings_get');
  const sel = (v, opts) => h('select', null, ...opts.map(([x, l]) => h('option', { value: x, selected: x === v }, l)));
  const lock = sel(s.autolockSecs, [[60, '1 minute'], [300, '5 minutes'], [900, '15 minutes'], [1800, '30 minutes'], [3600, '1 hour'], [0, 'Never']]);
  const clip = sel(s.clipboardSecs, [[10, '10 seconds'], [30, '30 seconds'], [60, '1 minute'], [120, '2 minutes'], [0, 'Never']]);
  const hot = h('input', { value: s.hotkey || '', spellcheck: 'false', placeholder: 'e.g. CommandOrControl+Shift+Space (empty = off)' });
  const chk = (checked, text) => { const i = h('input', { type: 'checkbox', checked }); return [i, h('label', { class: 'check' }, i, text)]; };
  const [toTray, toTrayRow] = chk(s.closeToTray !== false, 'Closing the window keeps OmniVault in the tray (off = quit)');
  const [onStart, onStartRow] = chk(s.showOnStart !== false, 'Show the window when OmniVault starts');
  const saved = await invoke('saved_accounts');
  const acctList = saved.length ? h('div', { class: 'sec' }, h('h3', null, 'Saved accounts'), ...saved.map((a) => h('div', { class: 'row' }, h('span', { class: 'v' }, `${a.email} · ${a.server}`),
    twoStep('Remove', async () => { await invoke('remove_account', { key: a.key }); closeModal(); if (S.account === a.key) S.account = null; await refresh(); })))) : null;
  openModal('Settings', h('label', null, 'Lock the vault after', lock), h('label', null, 'Clear the clipboard after', clip), h('label', null, 'Global shortcut to open OmniVault', hot), toTrayRow, onStartRow, acctList,
    h('p', { class: 'note' }, 'Shortcuts: Ctrl+F search · Ctrl+N new · ↑/↓ choose · Ctrl+Shift+C copy password · Ctrl+Shift+U copy user name · Ctrl+Shift+T copy code · Ctrl+L lock · Esc back · drag the column borders to resize (double-click resets)'),
    h('div', { class: 'buttons' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
      try {
        await invoke('settings_set', { value: { autolockSecs: Number(lock.value), clipboardSecs: Number(clip.value), hotkey: hot.value, closeToTray: toTray.checked, showOnStart: onStart.checked } });
        closeModal();
        toast('Settings saved');
      } catch (err) { toast(String(err)); }
    } }, 'Save')));
}

// ---------- resizable columns ----------

const WIDTHS = { side: { min: 140, max: 360, def: 200 }, list: { min: 220, max: 640, def: 320 } };

function setWidth(name, px, save = true) {
  const w = WIDTHS[name];
  const v = Math.round(Math.max(w.min, Math.min(w.max, px)));
  $('app').style.setProperty(`--${name}`, `${v}px`);
  if (save) { try { localStorage.setItem(`ov.w.${name}`, String(v)); } catch (_) { /* storage is optional */ } }
  return v;
}

function initSplit(handle, name) {
  const current = () => parseInt(getComputedStyle($('app')).getPropertyValue(`--${name}`), 10) || WIDTHS[name].def;
  handle.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    handle.classList.add('drag');
    const x0 = e.clientX, w0 = current();
    const move = (ev) => setWidth(name, w0 + ev.clientX - x0, false);
    const up = (ev) => {
      handle.classList.remove('drag');
      handle.releasePointerCapture(ev.pointerId);
      handle.removeEventListener('pointermove', move);
      handle.removeEventListener('pointerup', up);
      setWidth(name, current());
    };
    handle.addEventListener('pointermove', move);
    handle.addEventListener('pointerup', up);
  });
  handle.addEventListener('dblclick', () => setWidth(name, WIDTHS[name].def));
  handle.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      setWidth(name, current() + (e.key === 'ArrowRight' ? 16 : -16));
    }
  });
  try {
    const saved = Number(localStorage.getItem(`ov.w.${name}`));
    if (saved) setWidth(name, saved, false);
  } catch (_) { /* ignore */ }
}
initSplit($('split1'), 'side');
initSplit($('split2'), 'list');

// ---------- keyboard ----------

document.addEventListener('keydown', (e) => {
  if ($('app').hidden) return;
  const mod = e.ctrlKey || e.metaKey;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
  if (e.key === 'Escape') {
    if (!$('modal').hidden) return closeModal();
    if (S.mode === 'edit') { S.mode = 'view'; if (!S.detail.id) S.detail = null; return renderDetail(); }
    if ($('q').value) { $('q').value = ''; S.query = ''; return refresh(); }
    S.selected = null; S.detail = null; $('app').classList.remove('detail-open'); renderList(); renderDetail();
  } else if (mod && e.key.toLowerCase() === 'f') { e.preventDefault(); $('q').focus(); $('q').select(); }
  else if (mod && e.key.toLowerCase() === 'n') { e.preventDefault(); $('new').click(); }
  else if (mod && e.key.toLowerCase() === 'l') { e.preventDefault(); lockNow(); }
  else if (mod && e.shiftKey && S.selected && S.detail && !typing) {
    const k = e.key.toLowerCase();
    const map = { c: ['login.password', 'Password'], u: ['login.username', 'User name'], t: ['totp', 'Code'] };
    if (map[k]) { e.preventDefault(); copy(S.selected, map[k][0], map[k][1]); }
  } else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && S.mode === 'view' && !(typing && document.activeElement.id !== 'q')) {
    e.preventDefault();
    const i = S.items.findIndex((x) => x.id === S.selected);
    const next = S.items[Math.max(0, Math.min(S.items.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) { select(next.id); const li = document.querySelector(`#list li[data-id="${CSS.escape(next.id)}"]`); if (li) li.scrollIntoView({ block: 'nearest' }); }
  }
});

// ---------- events from the core ----------

listen('ov:locked', () => { resetSecondFactor(); password.value = ''; S.adding = false; S.account = null; fillAccounts().then(() => refresh()); });
listen('ov:shown', (event) => {
  if (!form.hidden) focusForm();
  else if (S.mode !== 'edit') { $('q').focus(); $('q').select(); }
  requestAnimationFrame(() => requestAnimationFrame(() => invoke('report_paint', { t0Us: event.payload })));
});

fillAccounts().then(() => refresh()).then(() => invoke('ui_ready'));
