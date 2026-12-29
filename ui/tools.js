'use strict';
// Dialogs: copying between accounts, organizations, folders, generators, password check, import and export, Sends,
// emergency access and settings.

// ---------- copy or move to another account ----------

function copyDialog(ids) {
  const from = new Set(S.items.filter((i) => ids.includes(i.id)).map((i) => i.account));
  const targets = writable().filter((a) => !(from.size === 1 && from.has(a.key)));
  if (!targets.length) return toast(t('No other account can be changed'));
  const folder = h('select');
  const acct = select(targets.map((a) => [a.key, a.email]), targets[0].key, { onchange: () => fill() });
  const fill = () => folder.replaceChildren(h('option', { value: '' }, t('No folder')), ...S.folders.filter((f) => f.account === acct.value).map((f) => h('option', { value: f.id }, f.name)));
  fill();
  const msg = note('');
  const run = async (remove) => {
    msg.textContent = t('Working …');
    try {
      const r = await invoke('transfer', { ids, account: acct.value, folder: folder.value || null, remove });
      S.marked.clear();
      closeModal();
      await refresh();
      showResult(r, remove ? t('{n} items moved', { n: r.done }) : t('{n} items copied', { n: r.done }));
    } catch (err) { msg.textContent = t(String(err)); }
  };
  openModal(t('Copy or move {n} items', { n: ids.length }), field(t('To account'), acct), field(t('Folder'), folder),
    note(t('What the other account cannot store is written into the notes. The password history stays with the original. When moving, the original goes to the trash.')), msg,
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Copy'), () => run(false)), button(t('Move'), () => run(true), { class: 'primary' })));
}

// ---------- organizations ----------

async function collectionsDialog(d) {
  let orgs;
  try { orgs = await invoke('organizations', { account: d.account }); } catch (err) { return toast(err); }
  const own = d.organization;
  const usable = own ? orgs.filter((o) => o.id === d.organizationId) : orgs.filter((o) => o.collections.some((c) => !c.readOnly));
  if (!usable.length) return toast(t('This account belongs to no organization you can add items to'));
  const chosen = new Set(own ? d.collectionIds || [] : []);
  const box = h('div', { class: 'sec' });
  const org = select(usable.map((o) => [o.id, o.name]), usable[0].id, { onchange: () => { chosen.clear(); draw(); } });
  const draw = () => box.replaceChildren(h('h3', null, t('Collections')), ...usable.find((o) => o.id === org.value).collections.map((c) => {
    const row = check(c.readOnly ? `${c.name} (${t('read-only')})` : c.name, chosen.has(c.id), (on) => { if (on) chosen.add(c.id); else chosen.delete(c.id); });
    row.input.disabled = c.readOnly;
    row.classList.add('pad');
    return row;
  }));
  draw();
  const msg = note('');
  const save = button(own ? t('Save') : t('Share'), async () => {
    // read-only collections stay as they are; the server refuses requests that name them
    const fixed = new Set(usable.find((o) => o.id === org.value).collections.filter((c) => c.readOnly).map((c) => c.id));
    const collections = [...chosen].filter((c) => !fixed.has(c));
    msg.textContent = t('Working …');
    try {
      if (own) await inv('set_collections', { id: d.id, collections });
      else await inv('share_item', { id: d.id, organization: org.value, collections });
      closeModal();
      await refresh();
      if (S.selected) await loadDetail();
      toast(own ? t('Saved') : t('Shared'));
    } catch (err) { msg.textContent = t(String(err)); }
  }, { class: 'primary' });
  openModal(own ? t('Collections') : t('Share with organization'), field(t('Organization'), org), box,
    own ? null : note(t('The item then belongs to the organization: everyone with access to the collections can see it. This cannot be undone here.')), msg,
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), save));
}

// ---------- sharing with users and groups (Passbolt) ----------

const RIGHTS = { 1: 'can read', 7: 'can change', 15: 'owner' };

async function shareDialog(id, name, account, folder) {
  let have;
  try { have = await inv('permissions', { id, folder }); } catch (err) { return toast(err); }
  const mine = have.find((p) => p.me);
  const may = !mine || mine.right === 15; // without an own row the access comes from a group; the server decides
  const rights = (value, onchange) => { const s = select(Object.entries(RIGHTS).map(([k, l]) => [k, t(l)]), value, { onchange }); s.disabled = !may; return s; };
  const changes = new Map();
  const added = [];
  const box = h('div', { class: 'sec' });
  const who = (p) => h('span', { class: 'v' }, p.name, h('span', { class: 'muted block' }, p.kind === 'Group' ? t('Group') : p.detail));
  const draw = () => box.replaceChildren(h('h3', null, t('Access')),
    ...have.filter((p) => !(changes.get(p.id) || {}).delete).map((p) => h('div', { class: 'row' }, who(p), h('span', { class: 'acts' }, rights(String((changes.get(p.id) || p).right), (e) => changes.set(p.id, { id: p.id, right: Number(e.target.value) })),
      may ? button(t('Remove'), () => { changes.set(p.id, { id: p.id, delete: true }); draw(); }, { class: 'small' }) : null))),
    ...added.map((p, n) => h('div', { class: 'row' }, who(p), h('span', { class: 'acts' }, rights(String(p.right), (e) => { p.right = Number(e.target.value); }), button(t('Remove'), () => { added.splice(n, 1); draw(); }, { class: 'small' })))));
  draw();
  const hits = h('div');
  let turn = 0;
  const search = h('input', { spellcheck: 'false', placeholder: t('Search users and groups'), 'aria-label': t('Search users and groups'), oninput: async () => {
    const n = ++turn;
    await new Promise((r) => setTimeout(r, 250));
    if (n !== turn) return;
    if (search.value.trim().length < 2) return hits.replaceChildren();
    try {
      const l = await invoke('share_targets', { account, query: search.value.trim() });
      if (n !== turn) return;
      hits.replaceChildren(...l.filter((x) => ![...have.filter((p) => !(changes.get(p.id) || {}).delete), ...added].some((p) => p.target === x.target)).slice(0, 10).map((x) => h('div', { class: 'row' }, who(x), button(t('Add'), () => { added.push({ ...x, right: 1 }); search.value = ''; hits.replaceChildren(); draw(); }, { class: 'small' }))));
    } catch (err) { hits.replaceChildren(note(t(String(err)))); }
  } });
  const msg = note('', { role: 'alert' });
  const save = button(t('Save'), async () => {
    const list = [...changes.values(), ...added.map((p) => ({ kind: p.kind, target: p.target, right: p.right }))];
    if (!list.length) return closeModal();
    save.disabled = true;
    msg.textContent = t('Working …');
    try {
      const failed = await inv('share_set', { id, folder, changes: list });
      closeModal();
      await refresh();
      showResult({ errors: failed.map((x) => t('{name}: not shared', { name: x })) }, t('Saved'));
    } catch (err) { msg.textContent = t(String(err)); save.disabled = false; }
  }, { class: 'primary' });
  openModal(t('Share {name}', { name }), 'wide', may ? search : null, hits, box, folder ? note(t('The change also applies to everything in the folder that belongs to you.')) : null, may ? null : note(t('Only owners can change the access.')), msg,
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), may ? save : null));
}

// ---------- folders and accounts ----------

function folderDialog(folder, account, onCreated) {
  const usable = writable().filter((a) => a.caps.folders);
  const acctSel = !folder && !account && !S.account && usable.length > 1 ? select(usable.map((a) => [a.key, a.email]), usable[0].key, { 'aria-label': t('Account') }) : null;
  const input = h('input', { value: folder ? folder.name : '', spellcheck: 'false', 'aria-label': t('Folder name') });
  const msg = note('', { role: 'alert' });
  const f = h('form', { onsubmit: async (e) => {
    e.preventDefault();
    try {
      const target = account || (acctSel ? acctSel.value : S.account || (usable[0] || {}).key);
      const id = await invoke('folder_save', { id: folder ? folder.id : null, name: input.value, account: folder ? null : target });
      closeModal();
      if (onCreated) await onCreated(id); else await refresh();
    } catch (err) { msg.textContent = t(String(err)); }
  } }, acctSel, input, msg, h('div', { class: 'buttons' },
    folder ? twoStep(t('Delete'), async () => { try { await invoke('folder_delete', { id: folder.id }); closeModal(); await refresh(); } catch (err) { msg.textContent = t(String(err)); } }) : null,
    button(t('Cancel'), closeModal), h('button', { class: 'primary', type: 'submit' }, t('Save'))));
  openModal(folder ? t('Rename folder') : t('New folder'), f, folder ? note(t('Deleting a folder keeps its items; they are then without a folder.')) : null);
  input.focus();
}

function colorDialog(a) {
  const pick = async (color) => { await attempt(() => invoke('account_color', { key: a.key, color })); closeModal(); await refresh(); };
  const own = h('input', { type: 'color', value: accountColor(a.key), 'aria-label': t('Own color'), onchange: (e) => pick(e.target.value) });
  openModal(t('Color of {account}', { account: a.email }), h('div', { class: 'swatches' }, ...COLORS.map((c) => h('button', { type: 'button', style: `background:${c}`, 'aria-label': c, onclick: () => pick(c) })), own), closeRow(button(t('Automatic'), () => pick(''))));
}

// ---------- generators ----------

const GEN = { mode: 'password', length: 20, lower: true, upper: true, digits: true, symbols: true, ambiguous: false, words: 5, separator: '-', capitalize: true, number: false, pin: 6 };
try { Object.assign(GEN, JSON.parse(localStorage.getItem('ov.gen') || '{}')); } catch (_) { /* defaults */ }

function generatorDialog(onUse) {
  const out = h('input', { readonly: true, class: 'mono', 'aria-label': t('Generated password') });
  const meter = strengthBar(out);
  const box = h('div', { class: 'edit' });
  const keep = () => { try { localStorage.setItem('ov.gen', JSON.stringify(GEN)); } catch (_) { /* optional */ } gen(); };
  const flag = (k, label) => check(label, GEN[k], (on) => { GEN[k] = on; keep(); });
  const num = (k, label, min, max) => {
    const name = h('span', null, `${label}: ${GEN[k]}`);
    return h('label', null, name, h('input', { type: 'range', min, max, value: GEN[k], oninput: (e) => { GEN[k] = Number(e.target.value); name.textContent = `${label}: ${GEN[k]}`; keep(); } }));
  };
  const tab = (m, label) => button(label, () => { GEN.mode = m; draw(); keep(); }, { class: GEN.mode === m ? 'primary' : '' });
  const draw = () => box.replaceChildren(
    h('div', { class: 'actions' }, tab('password', t('Password')), tab('passphrase', t('Passphrase')), tab('pin', t('PIN'))),
    ...(GEN.mode === 'password' ? [num('length', t('Length'), 8, 64), flag('lower', 'a–z'), flag('upper', 'A–Z'), flag('digits', '0–9'), flag('symbols', '!@#$%'), flag('ambiguous', t('Allow look-alike characters (0 O 1 l I)'))]
      : GEN.mode === 'pin' ? [num('pin', t('Length'), 4, 12)]
        : [num('words', t('Words'), 3, 12), field(t('Separator'), h('input', { value: GEN.separator, maxlength: 3, oninput: (e) => { GEN.separator = e.target.value; keep(); } })), flag('capitalize', t('Capitalize')), flag('number', t('Add a number'))]));
  async function gen() {
    try {
      out.value = GEN.mode === 'passphrase' ? await invoke('generate_passphrase', { options: { words: GEN.words, separator: GEN.separator, capitalize: GEN.capitalize, number: GEN.number } })
        : GEN.mode === 'pin' ? await invoke('generate_password', { options: { length: GEN.pin, lower: false, upper: false, digits: true, symbols: false, ambiguous: true } })
          : await invoke('generate_password', { options: { length: GEN.length, lower: GEN.lower, upper: GEN.upper, digits: GEN.digits, symbols: GEN.symbols, ambiguous: GEN.ambiguous } });
    } catch (err) { out.value = ''; toast(err); }
    meter.hidden = GEN.mode === 'pin';
    meter.update();
  }
  const used = () => invoke('generated_add', { text: out.value });
  const history = h('div');
  const showHistory = async (clear) => {
    const l = await invoke('generated_list', { clear: !!clear });
    history.replaceChildren(section(t('Recently used'), ...(l.length ? l.map((p) => valueRow('', p, { secret: true })) : [note(t('Nothing yet. Passwords you copy or use here are listed until OmniVault locks.'))]), l.length ? h('div', { class: 'row' }, button(t('Clear'), () => showHistory(true), { class: 'small' })) : null));
    for (const row of history.querySelectorAll('.row .acts')) {
      const p = l[[...history.querySelectorAll('.row .acts')].indexOf(row)];
      if (!copyOff) row.append(button(t('Copy'), () => copyText(p, t('Password')), { class: 'small' }));
    }
  };
  draw();
  openModal(t('Generator'), out, meter, box, history, h('div', { class: 'buttons' },
    button(t('Recently used'), () => showHistory()), button(t('Regenerate'), gen),
    copyButton(t('Copy'), async () => { await copyText(out.value, t('Password')); await used(); }),
    onUse ? button(t('Use'), async () => { await used(); const v = out.value; closeModal(); onUse(v); }, { class: 'primary' }) : button(t('Close'), closeModal)));
  gen();
}

function usernameDialog(onUse) {
  const first = writable().find((a) => /@/.test(a.email));
  const out = h('input', { readonly: true, class: 'mono', 'aria-label': t('User name') });
  const address = h('input', { spellcheck: 'false', oninput: () => gen() });
  const addressRow = field(t('Address'), address);
  const msg = note('', { role: 'alert' });
  const mode = select([['word', t('Random word')], ['plus', t('Address with an extension (name+random@…)')], ['catchall', t('Random address at my domain')]], 'word', { onchange: () => {
    addressRow.hidden = mode.value === 'word';
    addressRow.firstChild.textContent = mode.value === 'plus' ? t('My e-mail address') : t('My domain');
    address.value = mode.value === 'plus' && first ? first.email : '';
    gen();
  } });
  addressRow.hidden = true;
  async function gen() {
    try { out.value = await invoke('generate_username', { options: { mode: mode.value, address: address.value } }); msg.textContent = ''; } catch (err) { out.value = ''; msg.textContent = t(String(err)); }
  }
  openModal(t('Generate user name'), out, mode, addressRow, msg, h('div', { class: 'buttons' }, button(t('Regenerate'), gen), button(t('Cancel'), closeModal), button(t('Use'), () => { const v = out.value; if (!v) return; closeModal(); onUse(v); }, { class: 'primary' })));
  gen();
}

/** Reads an authenticator QR code from a picture: from the clipboard (screenshot) or a file. */
function qrDialog(onUse) {
  const msg = note('', { role: 'alert' });
  const read = async (args) => {
    msg.textContent = t('Reading …');
    try { const uri = await invoke('read_qr', args); closeModal(); onUse(uri); toast(t('Authenticator key read')); } catch (err) { msg.textContent = t(String(err)); }
  };
  const file = h('input', { type: 'file', accept: 'image/*', hidden: true, onchange: async () => { if (file.files[0]) read({ data: await fileBase64(file.files[0]) }); } });
  openModal(t('Read QR code'), note(t('Take a screenshot of the QR code (Windows: Win+Shift+S), then read it from the clipboard, or choose a picture. It is read on this computer only.')), msg, file,
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Picture file …'), () => file.click()), button(t('From the clipboard'), () => read({ data: null }), { class: 'primary' })));
}

// ---------- password check ----------

async function reportDialog() {
  const show = (i) => { closeModal(); S.query = ''; $('q').value = ''; setView('all').then(() => openItem(i.id)); };
  const row = (i, extra) => h('button', { type: 'button', class: 'report-item', onclick: () => show(i) }, h('i', { class: 'dot', style: `background:${accountColor(i.account)}` }), i.title || t('(no name)'), h('span', { class: 'muted' }, ` ${[i.subtitle, extra].filter(Boolean).join(' · ')}`));
  const many = (title, items) => h('details', { class: 'sec', open: false }, h('summary', null, title, h('span', { class: `tag${items.length ? '' : ' ok'}` }, items.length || '✓')), ...(items.length ? items : [note(t('None found.'))]));
  const groups = (l) => l.map((g) => h('div', { class: 'group' }, ...g.map((i) => row(i))));
  let r;
  try { r = await invoke('report', { account: S.account }); } catch (err) { return toast(err); }
  const breach = h('div', { class: 'sec' });
  const result = h('div');
  const run = async () => {
    result.replaceChildren(note(t('Checking …'), { id: 'breachProgress' }));
    try {
      await invoke('settings_set', { value: { breachCheck: true } });
      const b = await invoke('breach_check', { account: S.account });
      result.replaceChildren(...(b.found.length ? b.found.map((i) => row(i, t('seen {n} times', { n: i.count.toLocaleString(lang) }))) : [note(t('None of {n} passwords appears in a known breach.', { n: b.checked }))]));
    } catch (err) { result.replaceChildren(note(t(String(err)))); }
  };
  breach.append(h('h3', null, t('Known data breaches')), note(t('Asks the free service "Have I Been Pwned". Only the first 5 characters of a checksum of each password are sent, never the password or the checksum itself.')), h('div', { class: 'row' }, button(t('Check now'), run, { class: 'small' })), result);
  openModal(t('Check passwords'), 'wide',
    many(t('Weak passwords'), r.weak.map((i) => row(i))),
    many(t('Reused passwords'), groups(r.reused)),
    many(t('Duplicates (same website and user name)'), groups(r.duplicates)),
    many(t('Unsecured websites (http)'), r.unsecured.map((i) => row(i))),
    many(t('Logins without a one-time code'), r.withoutTotp.map((i) => row(i))),
    breach, note(t('Everything except the breach check happens on this computer.')), closeRow());
}
listen('ov:progress', (e) => { const p = $('breachProgress'); if (p) p.textContent = t('Checking … {done} of {total}', e.payload); });

// ---------- import and export ----------

function transferDialog() {
  const all = S.accounts;
  const targets = writable();
  const msg = note('', { role: 'status' });
  const target = select(targets.map((a) => [a.key, a.email]), (targets.find((a) => a.key === S.account) || targets[0] || {}).key);
  const file = h('input', { type: 'file', accept: '.json,.csv,.1pux,.zip,.kdbx,.xml,.txt', 'aria-label': t('File to import') });
  const filePw = h('input', { type: 'password', autocomplete: 'off' });
  const filePwRow = field(t('Password of the file'), filePw);
  filePwRow.hidden = true;
  file.addEventListener('change', () => { filePwRow.hidden = true; filePw.value = ''; });
  const doImport = button(t('Import'), async () => {
    const f = file.files[0];
    if (!f) return (msg.textContent = t('Choose a file first.'));
    doImport.disabled = true;
    msg.textContent = t('Importing …');
    try {
      const r = await invoke('import_file', { name: f.name, data: await fileBase64(f), password: filePwRow.hidden ? null : filePw.value, account: target.value, folder: null });
      if (r.status === 'password') {
        filePwRow.hidden = false;
        filePw.focus();
        msg.textContent = t('This file is protected with a password.');
      } else {
        msg.textContent = [t('{kind}: {n} items imported', { kind: r.kind, n: r.imported }), r.failed ? t('{n} failed', { n: r.failed }) : null, ...r.remarks].filter(Boolean).join(' · ');
        file.value = '';
        filePw.value = '';
        filePwRow.hidden = true;
        await refresh();
      }
    } catch (err) { msg.textContent = t(String(err)); }
    doImport.disabled = false;
  }, { class: 'primary' });

  const source = select([...(all.length > 1 ? [['', t('All accounts')]] : []), ...all.map((a) => [a.key, a.email])], S.account || (all.length > 1 ? '' : (all[0] || {}).key), { onchange: () => askFor() });
  const fmt = select([['protected', t('Bitwarden JSON, protected with a password')], ['json', t('Bitwarden JSON, not encrypted')], ['csv', t('CSV, not encrypted (logins and notes)')]], 'protected', { onchange: () => upd() });
  // every exported account is confirmed with its own password, or the PIN if it has none
  const confirms = h('div', { class: 'edit' });
  let secrets = {};
  const askFor = async () => {
    let checks = [];
    try { checks = await invoke('export_checks', { account: source.value || null }); } catch (err) { msg.textContent = t(String(err)); }
    secrets = {};
    const pinned = checks.filter((c) => c.method === 'pin'), open = checks.filter((c) => c.method === 'none');
    const row = (label, keys) => { const input = h('input', { type: 'password', autocomplete: 'off' }); for (const k of keys) secrets[k] = input; return field(label, input); };
    confirms.replaceChildren(...checks.filter((c) => c.method === 'password').map((c) => row(t('Password of {account}', { account: c.label }), [c.account])),
      ...(pinned.length ? [row(t('PIN of OmniVault (for {accounts})', { accounts: pinned.map((c) => c.label).join(', ') }), pinned.map((c) => c.account))] : []),
      ...(open.length ? [note(t('{accounts}: there is no password here that OmniVault could ask for. Set a PIN in the settings to protect the export.', { accounts: open.map((c) => c.label).join(', ') }), { class: 'note warn' })] : []),
      note(t('An export contains everything at once. That is why every account has to be confirmed; after 5 wrong attempts everything is locked.')));
  };
  const p1 = h('input', { type: 'password', autocomplete: 'off' });
  const p2 = h('input', { type: 'password', autocomplete: 'off' });
  const meter = strengthBar(p1);
  const protect = h('div', { class: 'edit' }, field(t('Password for the file'), p1, meter), field(t('Repeat the password'), p2));
  const warn = note(t('Warning: the file contains all passwords in plain text. Keep it safe and delete it after use.'), { class: 'note warn' });
  const upd = () => {
    protect.hidden = fmt.value !== 'protected';
    warn.hidden = fmt.value === 'protected';
  };
  upd();
  askFor();
  const doExport = button(t('Export'), async () => {
    if (fmt.value === 'protected' && p1.value !== p2.value) return (msg.textContent = t('The two passwords are different.'));
    msg.textContent = t('Exporting …');
    try {
      const r = await invoke('export_vault', { secrets: Object.fromEntries(Object.entries(secrets).map(([k, input]) => [k, input.value])), format: fmt.value, filePassword: p1.value || null, account: source.value || null });
      for (const x of [...Object.values(secrets), p1, p2]) x.value = '';
      meter.update();
      msg.textContent = t('{n} items saved to {path}', { n: r.items, path: r.path }) + (r.failed ? ` · ${t('{n} failed', { n: r.failed })}` : '');
    } catch (err) {
      const wrong = /^Wrong password: (.*)$/s.exec(String(err));
      msg.textContent = wrong ? t('Wrong password for {account}', { account: wrong[1] }) : t(String(err));
    }
  });
  openModal(t('Import / Export'), 'wide',
    targets.length ? h('div', { class: 'sec pad edit' }, h('h3', null, t('Import')), targets.length > 1 ? field(t('Into account'), target) : null, file, filePwRow, doImport,
      note(t('Bitwarden (JSON, also encrypted), 1Password (.1pux), Proton Pass (ZIP), KeePass (.kdbx, XML) and CSV files of other password managers and browsers. Items are added; nothing is overwritten.'))) : null,
    h('div', { class: 'sec pad edit' }, h('h3', null, t('Export')), all.length > 1 ? field(t('Account'), source) : null, field(t('Format'), fmt), protect, confirms, warn, doExport),
    msg, closeRow());
}

// ---------- mirror rules ----------

async function mirrorDialog() {
  const rules = await invoke('mirror_list');
  const saved = (key) => (accountOf(key) || S.saved.find((a) => a.key === key) || { email: '?' }).email;
  const folderOf = (id) => (id ? ` / ${(S.folders.find((f) => f.id === id) || { name: '…' }).name}` : '');
  const last = (r) => {
    const l = r.last;
    if (!l) return t('has not run yet');
    if (l.error) return `${fmtDate(l.at)}: ${t(l.error)}`;
    return [`${fmtDate(l.at)}: ${t('{a} new, {b} changed, {c} deleted', { a: l.created, b: l.updated, c: l.deleted })}`, l.skipped ? t('{n} skipped (ask for the master password)', { n: l.skipped }) : null, ...l.errors.slice(0, 5).map((x) => t(x))].filter(Boolean).join(' · ');
  };
  /** Runs a rule by hand; the questions that stopped it are asked now. */
  const runRule = async (id) => {
    for (let i = 0; i < 10; i++) {
      await invoke('mirror_run', { id });
      const l = ((await invoke('mirror_list')).find((x) => x.id === id) || {}).last || {};
      const stopped = [l.error, ...(l.errors || [])].find((x) => QUESTION.test(x));
      if (!stopped || !(await answer(stopped))) return;
    }
  };
  const again = (fn) => async () => { if (await attempt(fn)) { await refresh(); mirrorDialog(); } };
  const rows = rules.map((r) => {
    const on = check(t('active'), r.enabled, (enabled) => attempt(() => invoke('mirror_save', { rule: { id: r.id, enabled } })));
    return h('div', { class: 'row' }, h('span', { class: 'v' }, `${saved(r.source)}${folderOf(r.sourceFolder)} → ${saved(r.target)}${folderOf(r.targetFolder)}`, h('span', { class: 'muted block' }, `${t('{n} copies', { n: r.copies })}${r.deleteMissing ? ` · ${t('deletes missing')}` : ''} · ${last(r)}`)),
      h('span', { class: 'acts' }, on, button(t('Run now'), again(() => { toast(t('Working …')); return runRule(r.id); }), { class: 'small' }), twoStep(t('Delete'), again(() => invoke('mirror_delete', { id: r.id })), { class: 'small danger' })));
  });
  const accounts = S.accounts.map((a) => [a.key, a.email]);
  const targets = writable().map((a) => [a.key, a.email]);
  const folder = (none) => { const el = h('select'); el.fill = (key) => el.replaceChildren(h('option', { value: '' }, none), ...S.folders.filter((f) => f.account === key).map((f) => h('option', { value: f.id }, f.name))); return el; };
  const fromF = folder(t('All items')), toF = folder(t('No folder'));
  const from = select(accounts, null, { onchange: () => fromF.fill(from.value) });
  const to = select(targets, (targets.find(([k]) => k !== from.value) || [])[0], { onchange: () => toF.fill(to.value) });
  fromF.fill(from.value);
  toF.fill(to.value);
  const del = check(t('Delete the copy when the original is gone'), false);
  const add = section(t('New rule'), h('div', { class: 'edit pad' }, h('div', { class: 'grid' }, field(t('From account'), from), field(t('Folder'), fromF)), h('div', { class: 'grid' }, field(t('To account'), to), field(t('Folder'), toF)), del,
    button(t('Add rule'), again(() => invoke('mirror_save', { rule: { source: from.value, sourceFolder: fromF.value, target: to.value, targetFolder: toF.value, deleteMissing: del.input.checked } })), { class: 'primary' })));
  openModal(t('Mirror accounts'), 'wide', note(t('Keeps copies of the items of one account in another one, after every synchronization while both are unlocked. The original always wins; attachments and passkeys are not copied.')), ...rows,
    S.accounts.length > 1 && targets.length ? add : note(t('Unlock at least two accounts to add a rule.')), closeRow());
}

// ---------- Send ----------

const inDays = (n) => new Date(Date.now() + n * 86400000).toISOString();
const localInput = (iso) => { if (!iso) return ''; const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };

async function sendsDialog(key) {
  const accts = S.accounts.filter((a) => a.kind === 'bitwarden' && a.online);
  let account = key || (accts.find((a) => a.key === S.account) || accts[0] || {}).key;
  if (!account) return toast(t('Sends need a Bitwarden account that is online'));
  const box = h('div', { class: 'sec' });
  const load = async () => {
    box.replaceChildren(note(t('Loading …')));
    try {
      const l = await invoke('sends', { account });
      box.replaceChildren(...(l.length ? l.map((s) => h('div', { class: 'row' },
        h('span', { class: 'v' }, s.name, h('span', { class: 'muted block' }, [s.type === 'file' ? `${t('File')}: ${s.fileName}${s.sizeName ? ` (${s.sizeName})` : ''}` : t('Text'), t('deleted on {date}', { date: fmtDate(s.deletionDate) }), s.maxAccessCount ? t('{n} of {max} accesses', { n: s.accessCount, max: s.maxAccessCount }) : t('{n} accesses', { n: s.accessCount }), s.hasPassword ? t('password') : null, s.disabled ? t('disabled') : null, s.expirationDate && new Date(s.expirationDate) < new Date() ? t('expired') : null].filter(Boolean).join(' · '))),
        h('span', { class: 'acts' }, copyButton(t('Copy link'), () => copyText(s.link, t('Link')), { class: 'small' }), button(t('Edit'), () => edit(s), { class: 'small' }),
          twoStep(t('Delete'), async () => { if (await attempt(() => invoke('send_delete', { id: s.id, account }), t('Deleted'))) load(); }, { class: 'small danger' })))) : [note(t('No Sends yet. A Send shares a text or a file through a link that expires.'))]));
    } catch (err) { box.replaceChildren(note(t(String(err)))); }
  };
  const edit = (s) => {
    const v = (x) => h('input', { value: x || '', spellcheck: 'false', autocomplete: 'off' });
    const type = select([['text', t('Text')], ['file', t('File')]], s ? s.type : 'text', { onchange: () => upd() });
    type.disabled = !!s;
    const name = v(s && s.name), max = h('input', { type: 'number', min: 1, value: (s && s.maxAccessCount) || '' });
    const text = h('textarea', null, (s && s.text) || ''), notes = h('textarea', null, (s && s.notes) || '');
    const file = h('input', { type: 'file' });
    const del = h('input', { type: 'datetime-local', value: localInput(s ? s.deletionDate : inDays(7)), max: localInput(inDays(31)), required: true });
    const exp = h('input', { type: 'datetime-local', value: localInput(s && s.expirationDate) });
    const pw = h('input', { type: 'password', autocomplete: 'off', placeholder: s && s.hasPassword ? t('unchanged') : '' });
    const hidden = check(t('Hide the text until the recipient asks for it'), s && s.hidden), email = check(t('Hide my e-mail address from recipients'), s && s.hideEmail), off = check(t('Disabled: nobody can open it'), s && s.disabled);
    const textRow = field(t('Text'), text), fileRow = field(t('File'), s ? h('span', null, s.fileName) : file);
    const upd = () => { textRow.hidden = hidden.hidden = type.value !== 'text'; fileRow.hidden = type.value !== 'file'; };
    upd();
    const msg = note('', { role: 'alert' });
    const f = h('form', { class: 'edit', onsubmit: async (e) => {
      e.preventDefault();
      if (!s && type.value === 'file' && !file.files[0]) return (msg.textContent = t('Choose a file first.'));
      msg.textContent = t('Saving …');
      try {
        const data = { name: name.value, text: text.value, notes: notes.value, hidden: hidden.input.checked, hideEmail: email.input.checked, disabled: off.input.checked, password: pw.value, maxAccessCount: Number(max.value) || null,
          deletionDate: new Date(del.value).toISOString(), expirationDate: exp.value ? new Date(exp.value).toISOString() : '' };
        const upload = !s && type.value === 'file' ? { name: file.files[0].name, data: await fileBase64(file.files[0]) } : null;
        const r = await invoke('send_save', { id: s ? s.id : null, data, file: upload, account });
        if (!copyOff) await copyText(r.link, t('Link'));
        list();
      } catch (err) { msg.textContent = t(String(err)); }
    } }, field(t('Type'), type), field(t('Name'), name), textRow, fileRow, hidden, field(t('Notes (only for you)'), notes),
    h('div', { class: 'grid' }, field(t('Deleted on (31 days at most)'), del), field(t('Expires on (optional)'), exp)),
    h('div', { class: 'grid' }, field(t('Most accesses (optional)'), max), field(t('Password (optional)'), pw)),
    s && s.hasPassword ? button(t('Remove the password'), async () => { if (await attempt(() => invoke('send_remove_password', { id: s.id, account }), t('Password removed'))) list(); }, { class: 'small' }) : null,
    email, off, msg, h('div', { class: 'buttons' }, button(t('Back'), () => list()), h('button', { class: 'primary', type: 'submit' }, copyOff ? t('Save') : t('Save and copy link'))));
    openModal(s ? t('Edit Send') : t('New Send'), 'wide', f);
  };
  const list = () => {
    openModal(t('Sends'), 'wide', accts.length > 1 ? select(accts.map((a) => [a.key, a.email]), account, { onchange: (e) => { account = e.target.value; load(); } }) : null, box, closeRow(button(t('New Send'), () => edit(null), { class: 'primary' })));
    load();
  };
  list();
}

// ---------- emergency access (as trusted contact, read only) ----------

async function emergencyDialog(account) {
  const STATUS = { 0: 'invited', 1: 'accepted, not yet confirmed', 2: 'confirmed', 3: 'access requested', 4: 'access approved' };
  const box = h('div', { class: 'sec' });
  openModal(t('Emergency access'), 'wide', note(t('Accounts that named you as trusted contact. You can ask for access here and look at an approved vault; nothing of it is stored.')), box, closeRow());
  onModalClose(() => invoke('emergency_close'));
  const load = async () => {
    try {
      const l = await invoke('emergency_list', { account });
      box.replaceChildren(...(l.length ? l.map((g) => h('div', { class: 'row' }, h('span', { class: 'v' }, g.name || g.email, h('span', { class: 'muted block' }, `${g.email} · ${t(STATUS[g.status] || '?')} · ${t('waiting time: {n} days', { n: g.waitDays })}`)),
        h('span', { class: 'acts' }, g.status === 2 ? twoStep(t('Ask for access'), async () => { if (await attempt(() => invoke('emergency_request', { id: g.id, account }), t('Requested. The person is told and can refuse.'))) load(); }, { class: 'small' }) : null,
          g.status === 4 && !g.takeover ? button(t('Open'), () => open(g), { class: 'small' }) : null,
          g.status === 4 && g.takeover ? h('span', { class: 'muted' }, t('Take over: only in the Bitwarden apps')) : null))) : [note(t('Nobody has named you as trusted contact.'))]));
    } catch (err) { box.replaceChildren(note(t(String(err)))); }
  };
  const open = async (g) => {
    try {
      const l = await invoke('emergency_open', { id: g.id, account });
      const view = h('div');
      box.replaceChildren(h('h3', null, `${g.name || g.email} · ${t('read-only')}`), ...l.map((i) => h('button', { type: 'button', class: 'report-item', onclick: async () => {
        try { const d = await invoke('emergency_item', { id: i.id }); view.replaceChildren(h('h3', null, d.name), ...itemSections(d, true)); view.scrollIntoView(); } catch (err) { toast(err); }
      } }, i.title, h('span', { class: 'muted' }, ` ${i.subtitle}`))), view);
    } catch (err) { toast(err); }
  };
  load();
}

// ---------- settings ----------

/** Windows Hello with what each choice means for security; null on other systems. */
function helloSection(w, saved) {
  if (!w.system) return null;
  const act = async (cmd, args, done) => { await attempt(() => invoke(cmd, args), done); const y = $('modalBox').scrollTop; await settingsDialog(); $('modalBox').scrollTop = y; };
  const row = (text, btn) => h('div', { class: 'row' }, h('span', { class: 'v' }, text), btn);
  const title = t('Unlock with Windows Hello');
  const what = note(t('After locking, your face, your fingerprint or your Windows Hello PIN opens your accounts again. The key for this is tied to Windows Hello: without your confirmation no program can read it. Anyone who knows your Windows Hello PIN can open OmniVault.'));
  if (!w.set) {
    const setUp = button(t('Set up Windows Hello'), (e) => { e.target.disabled = true; act('hello_setup', {}, t('Windows Hello is set up')); }, { disabled: !w.ready });
    return section(title, what, note(w.ready ? t('Windows asks twice: for the new key and for its first use.') : t('Set up Windows Hello in the Windows settings first')), h('div', { class: 'row' }, setUp));
  }
  const removeIt = () => twoStep(t('Remove'), () => act('hello_remove', {}, t('Windows Hello removed')));
  if (w.protection === 'missing') {
    const again = button(t('Set up again'), (e) => { e.target.disabled = true; act('hello_setup', {}, t('Windows Hello is set up')); }, { class: 'primary', disabled: !w.ready });
    return section(title, what, h('div', { class: 'row' }, h('span', { class: 'v warn' }, t('Windows no longer has the key for OmniVault, for example because Windows Hello was reset. Until you set it up again, Windows Hello cannot open OmniVault.'))),
      note(w.ready ? t('Windows asks twice: for the new key and for its first use.') : t('Set up Windows Hello in the Windows settings first')), h('div', { class: 'row' }, again, removeIt()));
  }
  const restart = check(t('Also after a restart of OmniVault or the computer'), w.restart, (on) => { restart.input.disabled = true; act('hello_restart', { on }); });
  const inTpm = w.protection === 'tpm';
  restart.input.disabled = !inTpm && !w.restart;
  const keptIn = inTpm ? t('The key is in the TPM security chip.') : w.protection === 'software' ? t('The key is protected by software only, not by a TPM security chip.') : t('Windows does not say how the key is protected ({reason}).', { reason: w.reason });
  const byKey = new Map(saved.map((a) => [a.key, a]));
  return section(title, what, note(t('Malicious software in your user account can open a Windows Hello prompt too. Confirm it only if you just clicked in OmniVault.')),
    h('div', { class: 'row' }, h('span', { class: 'v' }, t('Windows Hello is set up.'), h('span', { class: inTpm ? 'muted block' : 'warn block' }, keptIn)), removeIt()),
    h('div', { class: 'row' }, restart),
    ...(inTpm || w.restart ? [note(t('Off: after a restart the master password is needed. On: the keys of your accounts are kept on this computer, encrypted with the key behind Windows Hello. KeePass and Passbolt accounts always need their password after a restart, because OmniVault never stores master passwords.'))]
      : w.protection !== 'software' ? [note(t('Not available: this needs a key that is surely in a TPM security chip. After a restart the master password is needed.'))]
      : w.tpm ? [note(t('Not available: Windows protects this key by software only. Somebody who gets hold of the disk could try out your Windows Hello PIN until your accounts open. After a restart the master password is therefore needed.')), note(t('The TPM security chip of this computer is active, but Windows Hello was probably set up before that and still keeps its keys in software. Setting it up again here does not change this, only resetting Windows Hello in Windows does. That deletes the PIN, face, fingerprint and all passkeys stored in Windows. The README of OmniVault explains the steps.'))]
      : [note(t('Not available: Windows reports no active TPM 2.0 security chip on this computer. Without one, somebody who gets hold of the disk could try out your Windows Hello PIN until your accounts open. After a restart the master password is therefore needed.')), note(t('Many computers have such a chip, but it is turned off in the BIOS/UEFI settings (often called fTPM, PTT or Security Device).'))]),
    ...w.items.map((k) => row(t('Items that ask for the master password accept Windows Hello: {account}', { account: (byKey.get(k) || {}).email || k }), button(t('Turn off'), () => act('hello_items_off', { key: k })))));
}

/** Browsers whose extension is connected, and where the browsers find OmniVault. */
function browserSection(b, saved) {
  const again = async (cmd, args, done) => { await attempt(() => invoke(cmd, args), done); const y = $('modalBox').scrollTop; await settingsDialog(); $('modalBox').scrollTop = y; };
  const row = (text, ...btn) => h('div', { class: 'row' }, h('span', { class: 'v' }, ...text), ...btn);
  return section(t('Browsers'), note(t('A connected extension can ask OmniVault whether it is locked and can lock it. It gets a login only from the accounts you choose, and only after you confirmed it in a window of OmniVault. First set up your browser here, then connect it.')),
    ...b.hosts.map((x) => row([x.name], x.set ? twoStep(t('Remove'), () => again('browsers_host', { id: x.id, on: false })) : button(t('Set up'), () => again('browsers_host', { id: x.id, on: true }, t('Restart the browser if it does not find OmniVault'))))),
    ...b.browsers.map((x) => row([x.name, h('span', { class: 'muted block' }, x.connected ? t('Connected now') : t('Last used: {date}', { date: fmtDate(x.used * 1000) })),
      h('span', { class: 'muted block' }, t('Accounts: {names}', { names: saved.filter((a) => (x.accounts || []).includes(a.key)).map((a) => a.email).join(', ') || t('none') })),
      (x.filled || []).length ? h('span', { class: 'muted block' }, t('Filled without asking again until locking: {pages}', { pages: x.filled.join(', ') })) : null,
      !x.lasting && h('span', { class: 'muted block' }, t('Until OmniVault is closed: none of the open accounts can protect this connection')),
      x.twice && h('span', { class: 'warn block' }, t('This connection was used twice at the same time. If you did not copy your browser profile, disconnect it and connect again.'))],
    button(t('Accounts …'), () => browserAccounts(x)), twoStep(t('Disconnect'), () => again('browsers_remove', { id: x.id }, t('Browser disconnected'))))),
    h('div', { class: 'row' }, button(t('Connect a browser'), connectBrowser)));
}

/** Which accounts a connected browser may ask for. */
async function browserAccounts(x) {
  const saved = await invoke('saved_accounts');
  const boxes = saved.map((a) => { const c = check(a.email, (x.accounts || []).includes(a.key)); c.input.value = a.key; return c; });
  openModal(t('Accounts for {name}', { name: x.name }), note(t('The extension can ask for logins of these accounts. You see every new address in a window and decide. Until OmniVault is locked, the same login then goes to the same address without asking again.')),
    ...boxes, h('div', { class: 'buttons' }, button(t('Cancel'), () => settingsDialog()), button(t('Save'), async () => {
      if (await attempt(() => invoke('browsers_accounts', { id: x.id, accounts: boxes.filter((c) => c.input.checked).map((c) => c.input.value) }))) settingsDialog();
    }, { class: 'primary' })));
}

/** Pairing: waits for the extension and lets the user compare the code. */
async function connectBrowser() {
  if (!(await attempt(() => invoke('browsers_open')))) return;
  const before = new Set((await invoke('browsers_status')).browsers.map((x) => x.id));
  let shown = '';
  let timer = 0;
  const end = () => { clearInterval(timer); invoke('browsers_cancel'); };
  const box = h('div', { 'aria-live': 'polite' }, note(t('Now choose “Connect with the app” in the settings of the OmniVault extension. This works for two minutes.')));
  openModal(t('Connect a browser'), box, h('div', { class: 'buttons' }, button(t('Cancel'), closeModal)));
  onModalClose(end);
  const answer = (code, same) => attempt(() => invoke('browsers_answer', { code, same }));
  timer = setInterval(async () => {
    const s = await invoke('browsers_status');
    if (!box.isConnected) return;
    const made = s.browsers.find((x) => !before.has(x.id));
    if (made) { closeModal(); toast(t('{name} is connected', { name: made.name })); browserAccounts(made); return; }
    if (s.waiting && s.waiting.code !== shown) {
      shown = s.waiting.code;
      box.replaceChildren(note(t('{name} wants to connect. Does the extension show the same code?', { name: s.waiting.name })), h('p', { class: 'code' }, `${shown.slice(0, 3)} ${shown.slice(3)}`),
        note(t('If the codes differ, another program is between the browser and OmniVault. Then refuse.')),
        h('div', { class: 'row' }, button(t('The codes differ'), () => answer(s.waiting.code, false)), button(t('Same code'), () => answer(s.waiting.code, true), { class: 'primary' })));
      box.querySelector('button').focus();
    } else if (!s.waiting && shown) {
      shown = '';
      box.replaceChildren(note(s.open ? t('Not connected. You can try again in the extension.') : t('Not connected. Close this and start again.')));
    } else if (!s.open && !s.waiting && !shown) {
      closeModal();
      toast(t('No browser has connected'));
    }
  }, 400);
}

async function settingsDialog() {
  const s = await invoke('settings_get');
  const prot = (await invoke('protection')) || {};
  const lock = select([[60, t('1 minute')], [300, t('{n} minutes', { n: 5 })], [900, t('{n} minutes', { n: 15 })], [1800, t('{n} minutes', { n: 30 })], [3600, t('1 hour')], [14400, t('{n} hours', { n: 4 })], [0, t('Never')]], s.autolockSecs);
  const clip = select([[10, t('{n} seconds', { n: 10 })], [30, t('{n} seconds', { n: 30 })], [60, t('1 minute')], [120, t('{n} minutes', { n: 2 })], [0, t('Never')]], s.clipboardSecs);
  const sync = select([[5, t('{n} minutes', { n: 5 })], [10, t('{n} minutes', { n: 10 })], [30, t('{n} minutes', { n: 30 })], [60, t('1 hour')], [0, t('Only by hand')]], s.syncMins);
  const language = select([['', t('As the system')], ...(window.OV_LANGUAGES || [['en', 'English']])], s.language);
  const hot = h('input', { value: s.hotkey || '', spellcheck: 'false', placeholder: 'CommandOrControl+Shift+Space' });
  const toTray = check(t('Closing the window keeps OmniVault in the tray (off = quit)'), s.closeToTray);
  const onStart = check(t('Show the window when OmniVault starts'), s.showOnStart);
  const withScreen = check(t('Also lock when the screen is locked or the computer was asleep'), s.lockWithScreen);
  const hours = (n) => [n, t('{n} hours', { n })];
  const days = (n) => [n, t('{n} days', { n })];
  const session = select([[0, t('Off')], [1, t('1 hour')], hours(4), hours(8), hours(12), hours(24)], s.maxSessionHours);
  const offline = select([[0, t('Never')], days(7), days(30), days(90), days(365)], s.offlineDays);
  const noCopy = check(t('Turn off copying to the clipboard'), s.noCopy, (on) => { clip.disabled = on; });
  clip.disabled = !!s.noCopy;
  const hide = check(t('Keep the window out of screenshots, recordings and shared screens'), s.hideFromCapture);
  hide.input.disabled = s.canHideFromCapture === false;
  const fixed = prot.state === 'waiting' || prot.state === 'asking';
  if (fixed) for (const el of [lock, clip, sync, session, offline, noCopy.input, withScreen.input, hide.input]) el.disabled = true;
  const protection = prot.state === 'asking' ? [note(t('OmniVault cannot vouch for your settings, so strict ones apply. They can be changed once you checked them.'), { class: 'note warn' }), button(t('Check settings'), () => { closeModal(); askProtection().catch(toast); })]
    : prot.state === 'waiting' ? [note(t('These settings are protected with the key of your Bitwarden account. Unlock it to change them.'), { class: 'note warn' })]
    : prot.state === 'plain' ? [note(t('These settings are not encrypted, because there is neither a Bitwarden account nor a usable keychain on this system. Other programs in your user account could change them unnoticed.'), { class: 'note warn' })]
    : [note(t('OmniVault stores these settings, your confirmations and the server addresses encrypted, and asks if another program changed them. This does not stop malicious software that targets OmniVault in your user account.'))];
  const plain = (await invoke('plain_servers')) || [];
  const plainList = plain.length ? section(t('Servers without encryption (http)'), note(t('You allowed connections to these servers although others in the same network can read and change them.')),
    ...plain.map((server) => h('div', { class: 'row' }, h('span', { class: 'v' }, server), button(t('Withdraw'), async () => { if (await attempt(() => invoke('plain_server_forget', { server }))) settingsDialog(); }, { class: 'small' })))) : null;
  const saved = await invoke('saved_accounts');
  const acctList = saved.length ? section(t('Saved accounts'), ...saved.map((a) => h('div', { class: 'row' }, h('span', { class: 'v' }, a.email, h('span', { class: 'muted block' }, a.server)),
    twoStep(t('Remove'), async () => { await invoke('remove_account', { key: a.key }); closeModal(); if (S.account === a.key) S.account = null; await fillAccounts(); await refresh(); })))) : null;
  const pin = h('input', { type: 'password', inputmode: 'numeric', autocomplete: 'off', maxlength: 12, placeholder: t('4 to 12 digits'), 'aria-label': t('PIN') });
  const pinSet = async (v, done) => { if (await attempt(() => invoke('pin_set', { pin: v }), done)) settingsDialog(); };
  const pinBox = section(t('Unlock with a PIN'), note(t('After locking, the PIN opens your accounts again until OmniVault is closed. After {n} wrong attempts the master password is needed.', { n: 5 })), note(t('A PIN is easier to watch and to guess than a master password. It works only while OmniVault is running.')),
    h('div', { class: 'row' }, s.pin ? h('span', { class: 'v' }, t('A PIN is set.')) : pin, s.pin ? twoStep(t('Remove'), () => pinSet('', t('PIN removed'))) : button(t('Set PIN'), () => (pin.value ? pinSet(pin.value, t('PIN set')) : pin.focus()))));
  const helloBox = helloSection(await invoke('hello_status'), saved);
  const updates = await invoke('update_status');
  const updateMode = updateChoice(updates.mode, updates.access);
  const updateBox = updateSection(updates, updateMode);
  const browserBox = browserSection(await invoke('browsers_status'), saved);
  openModal(t('Settings'), 'wide', field(t('Language'), language),
    section(t('Security'), h('div', { class: 'edit pad' }, ...protection,
      field(t('Lock the vault after'), lock), note(t('Until then, anyone at this computer can open and copy your passwords. With "Never" the accounts stay open until you lock them or quit OmniVault.')),
      withScreen, s.canSeeScreenLock === false ? note(t('OmniVault cannot notice on this system when the screen is locked. Choose a short time above or lock by hand (Ctrl+L).'), { class: 'note warn' }) : note(t('Protects your vault as soon as you lock the screen when you leave.')),
      field(t('Ask for the master passwords again after'), session), note(t('Ends the session even while you are working, and also if a PIN is set.')),
      field(t('Clear the clipboard after'), clip), note(t('Until then, other programs can read what you copied. Locking clears it at once, except with "Never".')),
      noCopy, note(t('Then nothing can be copied from OmniVault, not even with the keyboard or by selecting a text. This protects against programs that read the clipboard, but passwords have to be entered with auto-type or by hand.')),
      hide, note(s.canHideFromCapture === false ? t('This system offers no such protection: other programs may be able to record the window.') : t('Helps against accidental sharing and simple spying programs, but not against a camera or a program with administrator rights.')),
      field(t('Delete offline copies not renewed for'), offline), note(t('Offline copies of Bitwarden accounts are encrypted with your master password. Whoever steals such a file can try passwords without limit, so choose a strong master password. Every synchronization renews the copy.')))),
    helloBox, pinBox, browserBox, plainList, field(t('Synchronize every'), sync), field(t('Global shortcut to show and hide OmniVault (empty = off)'), hot), toTray, note(t('In the tray, open accounts stay open until they are locked.')), onStart, updateBox, acctList,
    h('details', { class: 'sec' }, h('summary', null, t('Keyboard shortcuts')), ...[['Ctrl+F', 'Search'], ['Ctrl+N', 'New item'], ['Ctrl+E', 'Edit'], ['↑ ↓', 'Choose an item'], ['Enter', 'Auto-type (in the search box)'], ['Ctrl+Shift+U / C / T', 'Copy user name, password, code'], ['Ctrl+Click, Shift+Click, Ctrl+A', 'Select several items'], ['Ctrl+1 … 9, Ctrl+0', 'Show one account, all accounts'], ['Ctrl+G', 'Generator'], ['Ctrl+R', 'Synchronize now'], ['Ctrl+L', 'Lock'], ['Esc', 'Back']].map(([k, l]) => h('div', { class: 'row' }, h('span', { class: 'k' }, k), h('span', { class: 'v' }, t(l))))),
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Save'), async () => {
      const ok = await attempt(() => invoke('settings_set', { value: { autolockSecs: Number(lock.value), clipboardSecs: Number(clip.value), syncMins: Number(sync.value), language: language.value, hotkey: hot.value, closeToTray: toTray.input.checked, showOnStart: onStart.input.checked, lockWithScreen: withScreen.input.checked, maxSessionHours: Number(session.value), offlineDays: Number(offline.value), hideFromCapture: hide.input.checked, noCopy: noCopy.input.checked, updateMode: updateMode.value } }), t('Settings saved'));
      if (!ok) return;
      closeModal();
      setLanguage(language.value);
      setCopyOff(noCopy.input.checked);
      fillKinds();
      await refresh();
    }, { class: 'primary' })));
}
