'use strict';
// The main window: sign-in, sidebar, item list, item details and editor.

// ---------- item types ----------

const BRANDS = ['', 'Visa', 'Mastercard', 'American Express', 'Discover', 'Diners Club', 'JCB', 'Maestro', 'UnionPay', 'RuPay', 'Other'];
const MONTHS = ['', ...Array.from({ length: 12 }, (_, i) => String(i + 1))];
const TYPES = {
  1: { key: 'login', label: 'Login', one: 'login', badge: 'LG', fields: [['username', 'User name', { user: true }], ['password', 'Password', { secret: true, gen: true }], ['totp', 'Authenticator key', { secret: true }]] },
  2: { key: null, label: 'Note', one: 'note', badge: 'NT', fields: [] },
  3: { key: 'card', label: 'Card', one: 'card', badge: 'CD', fields: [['cardholderName', 'Cardholder name'], ['brand', 'Brand', { select: BRANDS }], ['number', 'Number', { secret: true }], ['expMonth', 'Expiry month', { select: MONTHS }], ['expYear', 'Expiry year'], ['code', 'Security code', { secret: true }]] },
  4: { key: 'identity', label: 'Identity', one: 'identity', badge: 'ID', fields: [['title', 'Title'], ['firstName', 'First name'], ['middleName', 'Middle name'], ['lastName', 'Last name'], ['username', 'User name'], ['company', 'Company'], ['email', 'E-mail'], ['phone', 'Phone'], ['address1', 'Address 1'], ['address2', 'Address 2'], ['address3', 'Address 3'], ['city', 'City'], ['state', 'State'], ['postalCode', 'Postal code'], ['country', 'Country'], ['ssn', 'Social security number', { secret: true }], ['passportNumber', 'Passport number', { secret: true }], ['licenseNumber', 'License number', { secret: true }]] },
  5: { key: 'sshKey', label: 'SSH key', one: 'SSH key', badge: 'SK', fields: [['privateKey', 'Private key', { secret: true, multiline: true }], ['publicKey', 'Public key', { multiline: true }], ['keyFingerprint', 'Fingerprint']] },
};
const TYPE_ORDER = [1, 3, 4, 2, 5];
const FIELD_TYPES = [[0, 'Text'], [1, 'Hidden'], [2, 'Checkbox']];

/** Names like "--" or empty ones are placeholders: show the site or the user name instead. */
function displayTitle(i) {
  const raw = (i.title || '').trim();
  if (raw && !/^[-–—_.\s]+$/.test(raw)) return raw;
  try { if (i.uri) return new URL(/^[a-z]+:\/\//i.test(i.uri) ? i.uri : `https://${i.uri}`).hostname || raw; } catch (_) { /* not a URL */ }
  return i.subtitle || raw || t('(no name)');
}

// ---------- state ----------

const PAGE = 500;
const S = { view: 'all', query: '', items: [], total: 0, limit: PAGE, counts: {}, folders: [], online: true, selected: null, marked: new Set(), detail: null, mode: 'view', totpTimer: 0, account: null, accounts: [], saved: [], adding: false, pin: false, hello: false, kind: 'bitwarden' };

const accountOf = (key) => S.accounts.find((a) => a.key === key);
const capsOf = (key) => (accountOf(key) || {}).caps || {};
const writable = () => S.accounts.filter((a) => a.caps && a.caps.write);
const accountLabel = (key) => (accountOf(key) || {}).email || '';
const COLORS = ['#2f6fde', '#0f8a5f', '#b3541e', '#7b4bd1', '#b0306a', '#4d7c0f', '#0e7490', '#8a6d00'];
/** The chosen color of an account, or a fixed one by position in the list of saved accounts. */
function accountColor(key) {
  const a = accountOf(key) || S.saved.find((x) => x.key === key) || {};
  const n = Math.max(0, S.saved.findIndex((x) => x.key === key));
  return a.color || COLORS[n % COLORS.length];
}

// ---------- calls, with the master-password prompt for protected items ----------

async function inv(cmd, args) {
  try {
    return await invoke(cmd, args);
  } catch (err) {
    if (String(err) === 'reprompt' && (await askOwner(args && args.id))) return invoke(cmd, args);
    if (String(err) === 'reprompt') throw t('Not opened: the master password is needed');
    throw err;
  }
}

/** Windows Hello where the account accepts it, else the master password. */
async function askOwner(itemId) {
  const hello = itemId ? await invoke('hello_item', { id: itemId }).catch(() => ({})) : {};
  if (hello.set && hello.allowed) {
    try {
      await invoke('hello_confirm', { id: itemId });
      return true;
    } catch (err) { toast(err); }
  }
  return askMaster(itemId, hello.set && !hello.allowed);
}

function askMaster(itemId, offerHello) {
  return new Promise((resolve) => {
    const hello = check(t('From now on, accept Windows Hello instead for this account'), false);
    const input = h('input', { type: 'password', autocomplete: 'off', 'aria-label': t('Master password') });
    const msg = note('', { role: 'alert' });
    const ok = h('button', { class: 'primary', type: 'submit' }, t('Continue'));
    let result = false;
    const f = h('form', {
      onsubmit: async (e) => {
        e.preventDefault();
        ok.disabled = true;
        msg.textContent = t('Checking …');
        try {
          await invoke('verify_master', { password: input.value, id: itemId || null, hello: !!offerHello && hello.input.checked });
          result = true;
          input.value = '';
          closeModal();
        } catch (err) {
          msg.textContent = t(String(err));
          ok.disabled = false;
          input.select();
        }
      },
    }, h('p', { class: 'muted' }, t('This item asks for your master password.')), input,
    offerHello && hello, offerHello && note(t('Then your face, your fingerprint or your Windows Hello PIN is enough to open these items while OmniVault is unlocked. Leave this off if other people know that PIN.')), msg, h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), ok));
    openModal(t('Master password'), f);
    onModalClose(() => resolve(result));
  });
}

// ---------- sign-in ----------

/** Fields of the other account kinds. `secret` values are never remembered. */
const KINDS = {
  bitwarden: { label: 'Bitwarden / Vaultwarden' },
  kdbx: { label: 'KeePass database (.kdbx)', fields: [
    { key: 'path', label: 'Database file', pick: 'kdbx' },
    { key: 'password', label: 'Password', secret: true },
    { key: 'keyfile', label: 'Key file (optional)', pick: '' },
    { key: 'create', label: 'Create a new database at this place', flag: true },
  ] },
  pass: { label: 'pass / gopass', fields: [
    { key: 'path', label: 'Folder of the store', pick: '/', placeholder: '~/.password-store' },
    { key: 'decrypt', label: 'Decrypt entries', options: [['open', 'Only when opened (list from file names)'], ['all', 'All, for user names and addresses in the list']] },
    { key: 'program', label: 'Path of gpg (optional)' },
  ], hint: 'GnuPG must be installed; it asks for the passphrase itself.' },
  vault: { label: 'HashiCorp Vault / OpenBao', fields: [
    { key: 'url', label: 'Server address', placeholder: 'https://vault.example.org:8200' },
    { key: 'auth', label: 'Sign-in', options: [['token', 'Token'], ['userpass', 'User name and password (userpass)']] },
    { key: 'username', label: 'User name', when: ['auth', 'userpass'] },
    { key: 'password', label: 'Token or password', secret: true },
    { key: 'mount', label: 'KV mount', placeholder: 'secret' },
    { key: 'prefix', label: 'Path prefix (optional)', placeholder: 'team/web' },
    { key: 'namespace', label: 'Namespace (optional)' },
  ] },
  passbolt: { label: 'Passbolt', fields: [
    { key: 'server', label: 'Server address', placeholder: 'https://passbolt.example.org' },
    { key: 'username', label: 'User ID', placeholder: '8bb6e5e2-…' },
    { key: 'keyfile', label: 'Private key (recovery kit)', pick: '' },
    { key: 'password', label: 'Passphrase of the private key', secret: true },
    { key: 'code', label: 'Code of the second factor (if set up)', secret: true },
  ], hint: 'You find the user ID in Passbolt under Users: it is the long ID in the address of your entry.' },
  psono: { label: 'Psono', fields: [
    { key: 'server', label: 'Server address', placeholder: 'https://psono.example.org/server' },
    { key: 'username', label: 'User name', placeholder: 'name@example.org' },
    { key: 'password', label: 'Password', secret: true },
    { key: 'code', label: 'Code of the second factor (if set up)', secret: true },
  ] },
  onepassword: { label: '1Password', fields: [{ key: 'program', label: 'Path of op (optional)' }], hint: 'Uses the official 1Password command-line program "op". Turn on "Integrate with 1Password CLI" in the 1Password app.' },
  lastpass: { label: 'LastPass', fields: [{ key: 'program', label: 'Path of lpass (optional)' }], hint: 'Uses the official LastPass program "lpass". Sign in there first: lpass login <e-mail>.' },
  dashlane: { label: 'Dashlane (read-only)', fields: [{ key: 'program', label: 'Path of dcli (optional)' }], hint: 'Uses the official Dashlane program "dcli". Sign in there first: dcli sync.' },
};

const form = $('unlock');
const password = $('password');
const code = $('code');
const acctSelect = $('acct');
const kindSelect = $('kind');
let serverNote = null;
let provider = null;
let offered = [];
let kindInputs = {};

/** Fills the account chooser of the sign-in form with the saved accounts that are not open yet. */
async function fillAccounts(preferKey) {
  S.saved = await invoke('saved_accounts');
  const free = S.saved.filter((a) => !a.unlocked);
  $('acctRow').hidden = free.length === 0;
  acctSelect.replaceChildren(...free.map((a) => h('option', { value: a.key }, `${a.email} · ${a.server}`)), h('option', { value: '' }, t('Another account …')));
  const pick = preferKey === '' ? null : free.find((a) => a.key === preferKey) || free[0];
  acctSelect.value = pick ? pick.key : '';
  applyAccount();
}

function applyAccount() {
  const a = S.saved.find((x) => x.key === acctSelect.value);
  setKind(a ? a.kind : S.kind, a);
  $('kindRow').hidden = !!a;
  $('server').value = a && a.kind === 'bitwarden' ? a.server : '';
  if (serverNote) serverNote.remove(); // made anew in the current language
  $('serverRow').append(serverNote = plainNote($('server')));
  $('email').value = a && a.kind === 'bitwarden' ? a.email : '';
  $('clientId').value = (a && a.clientId) || '';
  $('clientSecret').value = '';
  $('apiKeyRow').open = !!(a && a.clientId);
  $('sso').value = (a && a.sso) || '';
  $('ssoRow').open = !!(a && a.sso);
  password.value = '';
  $('error').textContent = '';
  resetSecondFactor();
}

/** Shows the fields of an account kind, filled from a saved account. */
function setKind(kind, saved) {
  S.kind = kind;
  kindSelect.value = kind;
  const bw = kind === 'bitwarden';
  for (const id of ['serverRow', 'emailRow', 'passwordRow', 'apiKeyRow', 'ssoRow']) $(id).hidden = !bw;
  $('email').required = bw;
  password.required = bw;
  kindInputs = {};
  const conf = (saved && saved.config) || {};
  const warnings = [];
  const rows = (KINDS[kind].fields || []).filter((f) => !(saved && f.flag)).map((f) => {
    if (f.flag) {
      const c = check(t(f.label), false);
      kindInputs[f.key] = c.input;
      return c;
    }
    const input = f.options ? select(f.options.map(([v, l]) => [v, t(l)]), conf[f.key] || f.options[0][0])
      : f.multiline ? h('textarea', { spellcheck: 'false', rows: 3, placeholder: f.placeholder }, conf[f.key] || '')
        : h('input', { type: f.secret ? 'password' : 'text', spellcheck: 'false', autocomplete: 'off', placeholder: f.placeholder, value: conf[f.key] || '' });
    kindInputs[f.key] = input;
    if (f.key === 'url' || f.key === 'server') warnings.push([input, plainNote(input)]);
    const row = f.pick == null ? field(t(f.label), input) : field(t(f.label), h('span', { class: 'inline' }, input, button(t('Choose …'), async () => {
      const create = kindInputs.create && kindInputs.create.checked;
      const p = await invoke('pick_file', { save: !!create && f.key === 'path', extension: f.pick || null, name: f.pick ? `passwords.${f.pick}` : null }).catch((e) => { toast(e); return null; });
      if (p) input.value = p;
    })));
    if (f.when) {
      const upd = () => { row.hidden = kindInputs[f.when[0]].value !== f.when[1]; };
      kindInputs[f.when[0]].addEventListener('change', upd);
      upd();
    }
    return row;
  });
  if (!bw && !saved) {
    kindInputs.label = h('input', { spellcheck: 'false', autocomplete: 'off' });
    rows.push(field(t('Name of the account (optional)'), kindInputs.label));
  }
  for (const [input, warning] of warnings) rows.splice(rows.indexOf(input.closest('label')) + 1, 0, warning);
  if (KINDS[kind].hint) rows.push(note(t(KINDS[kind].hint)));
  if ((KINDS[kind].fields || []).some((f) => f.key === 'program')) rows.push(note(t('OmniVault remembers this program and asks before it uses another one or a changed one.')));
  $('kindFields').replaceChildren(...rows);
}

function fillKinds() {
  kindSelect.replaceChildren(...Object.entries(KINDS).map(([k, v]) => h('option', { value: k }, t(v.label))));
}
kindSelect.addEventListener('change', () => { setKind(kindSelect.value); resetSecondFactor(); focusForm(); });
acctSelect.addEventListener('change', () => { applyAccount(); focusForm(); });

async function startAdd(preferKey) {
  S.adding = true;
  await fillAccounts(preferKey || '');
  showLocked(false);
}

$('cancelAdd').addEventListener('click', () => { invoke('fill_signed_in'); S.adding = false; password.value = ''; resetSecondFactor(); $('error').textContent = ''; refresh(); });

function focusForm() {
  if (!$('pinForm').hidden) return $(S.hello ? 'helloGo' : 'pin').focus();
  if (S.kind !== 'bitwarden') {
    const list = Object.values(kindInputs);
    const el = list.find((x) => x.type !== 'checkbox' && !x.value) || list[0];
    return el && el.focus();
  }
  (provider !== null ? code : [$('server'), $('email'), password].find((f) => !f.value) || password).focus();
}

function showLocked(locked) {
  const pin = locked && (S.pin || S.hello) && !S.adding; // the short way back in: PIN, Windows Hello or both
  const showForm = (locked && !pin) || S.adding;
  $('pinForm').hidden = !pin;
  $('helloGo').hidden = $('helloNote').hidden = !S.hello;
  $('pinRow').hidden = $('pinGo').hidden = !S.pin;
  $('pinGo').className = S.hello ? '' : 'primary';
  form.hidden = !showForm;
  $('app').hidden = showForm || pin;
  $('cancelAdd').hidden = !S.adding || locked;
  if (showForm || pin) {
    drawer(false);
    if (!$('modal').hidden) closeModal();
    closeQuestions();
    closeMenu();
    clearInterval(S.totpTimer);
    S.detail = null;
    S.mode = 'view';
    S.marked.clear();
    $('detail').replaceChildren();
    $('list').replaceChildren();
    focusForm();
  }
}

const SECOND = { 0: 'Authenticator app', 1: 'E-mail', 2: 'Duo', 3: 'YubiKey', 6: 'Duo (organization)', 7: 'Security key' };
/** Confirmed elsewhere (Duo's page, the key), so there is no code to type. */
const NO_CODE = [2, 6, 7];
const DUO_HINT = 'Confirm the sign-in in the Duo window.';
const KEY_HINT = 'Insert your security key and touch it when it blinks.';
const SECOND_HINT = { 0: 'Enter the code from your authenticator app.', 1: 'A code was sent to your e-mail.', 2: DUO_HINT, 3: 'Touch your YubiKey.', 6: DUO_HINT, 7: KEY_HINT, 99: 'The server does not know this device yet and sent a code to your e-mail.' };

function resetSecondFactor() {
  provider = null;
  offered = [];
  $('codeRow').hidden = true;
  $('methods').replaceChildren();
  $('resend').hidden = true;
  code.value = '';
}

function useFactor(p) {
  provider = p;
  $('codeRow').hidden = NO_CODE.includes(p);
  code.value = '';
  code.inputMode = p === 3 ? 'text' : 'numeric';
  $('resend').hidden = p !== 1;
  $('error').textContent = t(SECOND_HINT[p]);
  const others = offered.filter((x) => x !== p);
  $('methods').replaceChildren(...others.map((x) => button(t('Use {method}', { method: t(SECOND[x]) }), () => { useFactor(x); if (x === 1) $('resend').click(); }, { class: 'link' })));
  if (NO_CODE.includes(p)) setTimeout(() => { if (provider === p) form.requestSubmit(); }); // starts at once
  else code.focus();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const go = $('go');
  if (go.disabled) return;
  go.disabled = true;
  const sso = S.kind === 'bitwarden' && $('sso').value.trim();
  const elsewhere = S.kind === 'bitwarden' && (NO_CODE.includes(provider) || (sso && provider === null));
  $('error').textContent = !elsewhere ? t('Unlocking …') : provider === null ? t('Finish the sign-in in your browser …') : t(SECOND_HINT[provider]);
  $('stop').hidden = !elsewhere;
  for (const b of $('methods').children) b.disabled = true;
  let done = false;
  try {
    let r;
    if (S.kind === 'bitwarden') {
      r = await invoke('unlock', { server: $('server').value, email: $('email').value, password: password.value, saved: !!acctSelect.value, provider, token: provider === null || NO_CODE.includes(provider) ? null : code.value, sso: sso || null, browserText: t('You are signed in. You can close this page and go back to OmniVault.'), clientId: $('clientId').value || null, clientSecret: $('clientSecret').value || null });
    } else {
      const saved = S.saved.find((x) => x.key === acctSelect.value);
      const config = {}, secrets = {};
      for (const f of KINDS[S.kind].fields) if (kindInputs[f.key]) (f.secret ? secrets : config)[f.key] = f.flag ? kindInputs[f.key].checked : kindInputs[f.key].value.trim();
      r = await invoke('connect', { kind: S.kind, label: saved ? saved.email : kindInputs.label.value, config: { ...((saved && saved.config) || {}), ...config }, secrets, saved: !!saved });
    }
    if (r.status === 'newdevice') return useFactor(99);
    if (r.status === 'twofactor') {
      offered = r.providers.map(Number).filter((p) => SECOND[p]);
      if (!offered.length) {
        $('error').textContent = t('This account only offers second factors the app does not support yet. Sign in with your API key (below) instead.');
        $('apiKeyRow').open = true;
        return;
      }
      return useFactor([0, 3, 7, 2, 6, 1].find((p) => offered.includes(p)));
    }
    done = true;
    resetSecondFactor();
    $('error').textContent = '';
    Object.assign(S, { adding: false, view: 'all', account: null, query: '' });
    $('q').value = '';
    await refresh();
    if (r.offline) toast(t('Offline: showing the last synced vault (read-only)'));
    else if (r.readOnly) toast(t('This account uses Bitwarden\'s new encryption format. OmniVault can only read it so far.'));
    else if (r.skipped) toast(t('{n} items could not be read', { n: r.skipped }));
    if (r.helloAsks) {
      toast(t('Windows Hello asks once, so that it can open OmniVault after a restart.'));
      invoke('hello_activate').catch((err) => toast(err));
    }
  } catch (err) {
    $('error').textContent = t(String(err));
    if (provider !== null) code.value = '';
  } finally {
    go.disabled = false;
    $('stop').hidden = true;
    for (const b of $('methods').children) b.disabled = false;
    if (done || (provider === null && S.kind === 'bitwarden')) password.value = '';
    if (done) for (const f of KINDS[S.kind].fields || []) if (f.secret && kindInputs[f.key]) kindInputs[f.key].value = '';
  }
});

$('stop').addEventListener('click', () => invoke('unlock_cancel'));

$('resend').addEventListener('click', async () => {
  try {
    await invoke('resend_code', { server: $('server').value, email: $('email').value, password: password.value, saved: !!acctSelect.value });
    $('error').textContent = t('Code sent again.');
  } catch (err) {
    $('error').textContent = t(String(err));
  }
});

$('pinForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pin = $('pin').value;
  $('pin').value = '';
  $('pinGo').disabled = true;
  $('pinError').textContent = t('Unlocking …');
  try {
    unlockedAgain(await invoke('pin_unlock', { pin }));
  } catch (err) {
    $('pinError').textContent = t(String(err));
  }
  $('pinGo').disabled = false;
  await fillAccounts();
  await refresh();
  if (!form.hidden) $('error').textContent = $('pinError').textContent;
});

function unlockedAgain(failed) {
  $('pinError').textContent = '';
  if (failed) toast(t('{n} accounts could not be opened. Sign in to them again.', { n: failed }));
}

// Only a click opens the Windows prompt, never OmniVault by itself: a prompt that nobody asked for is then suspicious.
$('helloGo').addEventListener('click', async () => {
  $('helloGo').disabled = true;
  $('pinError').textContent = t('Waiting for Windows Hello …');
  try {
    unlockedAgain(await invoke('hello_unlock'));
  } catch (err) {
    $('pinError').textContent = t(String(err));
  }
  $('helloGo').disabled = false;
  await fillAccounts();
  await refresh();
});
$('pinForget').addEventListener('click', () => lockNow(true));

async function lockNow(forget) {
  await invoke('lock', { forget: !!forget });
  Object.assign(S, { adding: false, account: null });
  resetSecondFactor();
  password.value = '';
  $('pinError').textContent = '';
  await fillAccounts();
  await refresh();
}

async function lockAccount(key) {
  await invoke('lock_account', { key });
  if (S.account === key) S.account = null;
  await refresh();
}

// ---------- navigation ----------

function navButton(view, label, count, menu) {
  return h('button', { class: S.view === view ? 'on' : '', onclick: () => setView(view), oncontextmenu: menu && ((e) => { e.preventDefault(); openMenu(e.clientX, e.clientY, menu); }) },
    h('span', { class: 'ell' }, label), count != null ? h('span', { class: 'count' }, count) : null);
}

function setAccount(key) {
  S.account = S.account === key ? null : key;
  setView('all');
}

function accountRows() {
  const dot = (a) => h('i', { class: 'dot', style: `background:${accountColor(a.key)}` });
  const open = S.accounts.map((a) => h('div', { class: `acctrow${S.account === a.key ? ' on' : ''}`, oncontextmenu: (e) => { e.preventDefault(); openMenu(e.clientX, e.clientY, accountMenu(a)); } },
    h('button', { class: 'name', title: `${a.email} · ${a.server}${a.online ? '' : ` (${t('offline')})`}`, onclick: () => setAccount(a.key) }, h('span', { class: 'ell' }, dot(a), a.email, a.online ? '' : ' ⚠'), h('span', { class: 'count' }, a.count)),
    button('⋯', (e) => { const r = e.target.getBoundingClientRect(); openMenu(r.left, r.bottom, accountMenu(a)); }, { class: 'small', 'data-menu': true, title: t('Account menu'), 'aria-label': t('Account menu') })));
  const locked = S.saved.filter((a) => !a.unlocked).map((a) => h('div', { class: 'acctrow locked' },
    h('button', { class: 'name', title: t('Unlock this account'), onclick: () => startAdd(a.key) }, h('span', { class: 'ell' }, dot(a), a.email), h('span', { class: 'count' }, t('locked')))));
  return [...open, ...locked];
}

const accountMenu = (a) => [
  [t('Synchronize now'), () => syncNow(a.key)],
  [t('Color …'), () => colorDialog(a)],
  a.kind === 'bitwarden' && a.online ? [t('Sends'), () => sendsDialog(a.key)] : null,
  a.kind === 'bitwarden' && a.online ? [t('Emergency access'), () => emergencyDialog(a.key)] : null,
  [t('Lock this account'), () => lockAccount(a.key)],
];

const folderName = (f) => (S.accounts.length > 1 && !S.account ? `${f.name} · ${accountLabel(f.account)}` : f.name);

function folderMenu(f) {
  const c = capsOf(f.account);
  const l = [c.folders ? [t('Rename or delete folder …'), () => folderDialog(f)] : null, c.share ? [t('Share …'), () => shareDialog(f.id, f.name, f.account, true)] : null].filter(Boolean);
  return l.length ? l : null;
}

function renderNav() {
  const c = S.counts;
  const canFolder = writable().some((a) => a.caps.folders && (!S.account || a.key === S.account));
  $('nav').replaceChildren(...[
    h('div', { class: 'group' }, h('span', null, t('Accounts')), h('button', { class: 'small', title: t('Add account'), 'aria-label': t('Add account'), onclick: () => startAdd() }, '+')),
    ...accountRows(),
    h('div', { class: 'group' }, t('Vault')),
    navButton('all', t('All items'), c.all),
    navButton('favorites', t('Favorites'), c.favorites),
    h('div', { class: 'group' }, t('Types')),
    ...TYPE_ORDER.filter((n) => n === 1 || c[`type${n}`]).map((n) => navButton(`type:${n}`, t(TYPES[n].label), c[`type${n}`])),
    h('div', { class: 'group' }, h('span', null, t('Folders')), canFolder ? h('button', { class: 'small', title: t('New folder'), 'aria-label': t('New folder'), onclick: () => folderDialog(null) }, '+') : null),
    ...S.folders.map((f) => navButton(`folder:${f.id}`, folderName(f), f.count, folderMenu(f))),
    navButton('nofolder', t('No folder'), c.nofolder),
    h('div', { class: 'group' }, t('More')),
    navButton('trash', t('Trash'), c.trash),
    button(t('Check passwords'), () => reportDialog()),
    button(t('Generator'), () => generatorDialog(null)),
    S.accounts.some((a) => a.kind === 'bitwarden' && a.online) ? button(t('Sends'), () => sendsDialog()) : null,
    button(t('Import / Export'), () => transferDialog()),
    S.accounts.length > 1 || S.saved.length > 1 ? button(t('Mirror accounts'), () => mirrorDialog()) : null,
    button(t('Synchronize now'), () => syncNow()),
    button(t('Settings'), () => settingsDialog()),
    button(S.accounts.length > 1 ? t('Lock all') : t('Lock'), () => lockNow()),
  ].filter(Boolean));
  $('burger').title = t('Accounts, folders and more');
  $('burger').setAttribute('aria-label', $('burger').title);
}

/** In a narrow window the sidebar is a drawer, opened with the button beside the search. */
function drawer(open) {
  $('app').classList.toggle('side-open', open);
  $('burger').setAttribute('aria-expanded', String(open));
}
$('burger').addEventListener('click', () => { drawer(true); const b = $('nav').querySelector('button'); if (b) b.focus(); });
$('shade').addEventListener('click', () => drawer(false));
// every entry leads somewhere else, except the small menu buttons of the accounts
$('nav').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b && !b.hasAttribute('data-menu')) drawer(false); });

// what was placed for the old size of the window goes away with it
window.addEventListener('resize', closeMenu);
matchMedia('(max-width: 900px)').addEventListener('change', () => drawer(false));

/** What the list is limited to, for the footer: the sidebar may be hidden. */
function filterName() {
  const f = S.view.startsWith('folder:') ? S.folders.find((x) => `folder:${x.id}` === S.view) : null;
  const view = f ? f.name : S.view.startsWith('type:') ? t(TYPES[S.view.slice(5)].label) : { favorites: t('Favorites'), nofolder: t('No folder'), trash: t('Trash') }[S.view];
  return [S.account ? accountLabel(S.account) : null, view].filter(Boolean).join(' / ');
}

function setView(v) {
  Object.assign(S, { view: v, selected: null, detail: null, mode: 'view', limit: PAGE });
  S.marked.clear();
  $('app').classList.remove('detail-open');
  return refresh();
}

async function syncNow(account) {
  toast(t('Synchronizing …'));
  await attempt(() => invoke('sync_now', { account: account || null }), t('Synchronized'));
  await refresh();
}

// ---------- list ----------

function renderList() {
  const many = S.accounts.length > 1 && !S.account;
  const rows = S.items.map((i) => h('li', { class: `${i.id === S.selected ? 'on' : ''}${S.marked.has(i.id) ? ' marked' : ''}`, role: 'option', 'aria-selected': i.id === S.selected || S.marked.has(i.id) ? 'true' : 'false', 'data-id': i.id,
    onclick: (e) => clickRow(e, i), oncontextmenu: (e) => { e.preventDefault(); itemMenu(e, i); }, ondblclick: () => { if (i.password) copy(i.id, 'login.password', t('Password')); } },
  h('span', { class: 'badge' }, (TYPES[i.type] || {}).badge || '?'),
  h('span', { class: 'main' }, h('span', { class: 'title' }, displayTitle(i)), h('span', { class: 'sub' }, i.subtitle || ''),
    many ? h('span', { class: 'acct' }, h('i', { class: 'dot', style: `background:${accountColor(i.account)}` }), accountLabel(i.account)) : null),
  i.favorite ? h('span', { class: 'star', title: t('Favorite') }, '★') : null));
  if (S.total > S.items.length) rows.push(h('li', { class: 'more', onclick: () => { S.limit += PAGE * 4; refresh(); } }, t('Show more ({n} left)', { n: S.total - S.items.length })));
  $('list').replaceChildren(...rows);
  renderFooter();
  showTarget();
}

function renderFooter() {
  const n = S.marked.size;
  if (!n) {
    const text = S.total === 1 ? t('1 item') : t('{n} items', { n: S.total });
    const only = filterName();
    return $('count').replaceChildren(h('span', null, (only ? `${only}: ` : '') + text + (S.online ? '' : ` · ${t('read-only')}`)));
  }
  const ids = [...S.marked];
  const run = (action, folder) => bulk(ids, action, folder);
  const acts = S.view === 'trash'
    ? [button(t('Restore'), () => run('restore')), button(t('Delete permanently'), () => run('purge'), { class: 'danger' })]
    : [button(t('Folder …'), () => bulkFolder(ids)), button(t('Favorite'), () => run('favorite')), S.accounts.length > 1 ? button(t('Copy or move …'), () => copyDialog(ids)) : null, button(t('Trash'), () => run('trash'), { class: 'danger' })];
  $('count').replaceChildren(h('span', null, t('{n} selected', { n })), h('span', { class: 'bulk' }, ...acts.filter(Boolean), button(t('Clear'), () => { S.marked.clear(); renderList(); })));
}

function clickRow(e, i) {
  if (e.ctrlKey || e.metaKey) {
    if (S.marked.has(i.id)) S.marked.delete(i.id); else S.marked.add(i.id);
    if (S.selected && !S.marked.size) S.marked.clear();
    return renderList();
  }
  if (e.shiftKey && S.selected) {
    const [a, b] = [S.selected, i.id].map((x) => S.items.findIndex((y) => y.id === x)).sort((x, y) => x - y);
    S.items.slice(Math.max(0, a), b + 1).forEach((x) => S.marked.add(x.id));
    return renderList();
  }
  S.marked.clear();
  return openItem(i.id);
}

function itemMenu(e, i) {
  if (!S.marked.has(i.id)) S.marked.clear();
  const c = capsOf(i.account);
  const live = S.view !== 'trash';
  const web = /^https?:/i.test(i.uri || '');
  openMenu(e.clientX, e.clientY, [
    [t('Open'), () => openItem(i.id)],
    i.type === 1 && i.subtitle && !copyOff ? [t('Copy user name'), () => copy(i.id, 'login.username', t('User name'))] : null,
    i.password && !copyOff ? [t('Copy password'), () => copy(i.id, 'login.password', t('Password'))] : null,
    i.totp && !copyOff ? [t('Copy one-time code'), () => copy(i.id, 'totp', t('Code'))] : null,
    web ? [t('Open website'), () => attempt(() => invoke('open_url', { url: i.uri }))] : null,
    i.type === 1 && live ? [t('Auto-type'), () => autotype(i.id)] : null,
    c.write && live ? [t('Edit'), async () => { await openItem(i.id); if (S.detail && S.detail.editable) { S.mode = 'edit'; renderDetail(); } }] : null,
    c.write && live ? [t('Duplicate'), () => duplicate(i.id)] : null,
    S.accounts.length > 1 && live ? [t('Copy or move to another account …'), () => copyDialog([i.id])] : null,
    c.write && live ? [t('Move to trash'), () => bulk([i.id], 'trash')] : null,
    c.write && !live ? [t('Restore'), () => bulk([i.id], 'restore')] : null,
  ]);
}

/** Reports how an action on several items went. */
function showResult(r, done) {
  const lines = [...(r.errors || []), ...(r.notes || [])];
  if (!lines.length) return toast(done);
  openModal(done, ...lines.slice(0, 50).map((x) => note(x)), closeRow());
}

async function bulk(ids, action, folder, sure) {
  const gone = action === 'trash' && !sure && S.items.some((i) => ids.includes(i.id) && !capsOf(i.account).trash);
  const n = ids.length;
  // the number is named before anything that is hard to take back or touches a lot
  if (!sure && (gone || action === 'purge' || (action === 'trash' && n > 1) || n >= 20)) {
    const forGood = gone || action === 'purge';
    const title = forGood ? t('Delete permanently?') : action === 'trash' ? t('Move to trash?') : t('Change many items?');
    const text = forGood ? t('{n} items are deleted for good. This cannot be undone.', { n }) : t('This changes {n} items at once.', { n });
    return openModal(title, note(text), gone ? note(t('This account has no trash: the items are deleted for good.')) : null, h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('{action}: {n}', { n, action: forGood ? t('Delete permanently') : action === 'trash' ? t('Move to trash') : t('Continue') }), () => { closeModal(); bulk(ids, action, folder, true); }, { class: 'danger' })));
  }
  try {
    if (ids.length > 5) toast(t('Working …'));
    const r = await invoke('bulk', { ids, action, folder: folder || null });
    S.marked.clear();
    if (ids.includes(S.selected) && action !== 'favorite') { S.selected = null; S.detail = null; }
    await refresh();
    showResult(r, t('{n} items changed', { n: r.done }));
  } catch (err) { toast(err); }
}

function bulkFolder(ids) {
  const keys = new Set(S.items.filter((i) => ids.includes(i.id)).map((i) => i.account));
  if (keys.size > 1) return toast(t('Choose items of one account to put them into a folder'));
  const key = [...keys][0];
  const sel = select([['', t('No folder')], ...S.folders.filter((f) => f.account === key).map((f) => [f.id, f.name])], '');
  openModal(t('Move to folder'), sel, h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Move'), () => { const f = sel.value; closeModal(); bulk(ids, 'folder', f); }, { class: 'primary' })));
}

async function duplicate(id) {
  try {
    const d = await inv('get_item', { id });
    const copyOf = { ...d, id: null, name: `${d.name} (${t('copy')})`, attachments: [], history: [], organization: false };
    if (copyOf.login) copyOf.login = { ...copyOf.login, passkeys: [] };
    S.selected = null;
    S.detail = copyOf;
    S.mode = 'edit';
    $('app').classList.add('detail-open');
    renderList();
    renderDetail();
  } catch (err) { toast(err); }
}

let refreshes = 0;
async function refresh() {
  const n = ++refreshes;
  const [res, saved] = await Promise.all([invoke('list_items', { query: S.query, view: S.view, account: S.account, limit: S.limit }), invoke('saved_accounts')]);
  if (n !== refreshes) return; // a newer request is on its way
  S.pin = !!res.pin;
  S.hello = !!res.hello;
  S.saved = saved;
  const opened = !res.locked && $('app').hidden;
  showLocked(res.locked);
  if (res.locked) return;
  if (opened) askProtection().catch(toast);
  S.accounts = res.accounts || [];
  if (S.account && !accountOf(S.account)) { S.account = null; return refresh(); }
  Object.assign(S, { items: res.items, total: res.total, counts: res.counts || {}, folders: res.folders || [], online: res.online !== false });
  if (S.view.startsWith('folder:') && !S.folders.some((f) => `folder:${f.id}` === S.view)) { S.view = 'all'; return refresh(); }
  for (const id of S.marked) if (!S.items.some((i) => i.id === id)) S.marked.delete(id);
  renderNav();
  renderList();
  if (S.mode === 'edit') return; // never throw away what is being typed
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
$('q').addEventListener('input', (e) => { S.query = e.target.value; S.limit = PAGE; refresh(); });

async function openItem(id) {
  S.selected = id;
  S.mode = 'view';
  $('app').classList.add('detail-open');
  renderList();
  await loadDetail();
}

async function loadDetail() {
  clearInterval(S.totpTimer);
  if (!S.selected) { S.detail = null; return renderDetail(); }
  const id = S.selected;
  try {
    const d = await inv('get_item', { id });
    if (S.selected !== id) return;
    S.detail = d;
  } catch (err) {
    if (S.selected !== id) return;
    S.detail = null;
    toast(err);
    S.selected = null;
    renderList();
  }
  renderDetail();
}

// ---------- detail: view ----------

async function copy(id, path, label) {
  if (copyOff) return toast(t('Copying is turned off in the settings'));
  try {
    await inv('copy_field', { id, path });
    const s = (await invoke('settings_get')).clipboardSecs;
    toast(s ? t('{label} copied, clears in {s} s', { label, s }) : t('{label} copied', { label }));
  } catch (err) {
    toast(err);
  }
}

const MASK = '••••••••••';

function valueRow(label, value, { secret, id, path, mono, url } = {}) {
  if (value === '' || value == null) return null;
  const v = h('span', { class: `v${mono || secret ? ' mono' : ''}${secret ? ' masked' : ''}` }, secret ? MASK : value);
  let shown = !secret;
  const acts = h('span', { class: 'acts' });
  if (secret) {
    acts.append(button(t('Show'), (e) => {
      shown = !shown;
      v.replaceChildren(...(shown ? colored(value) : [MASK]));
      v.classList.toggle('masked', !shown);
      e.target.textContent = shown ? t('Hide') : t('Show');
    }, { class: 'small' }));
  }
  if (url) acts.append(button(t('Open'), () => attempt(() => invoke('open_url', { url: value })), { class: 'small' }));
  if (copyOff) { /* no button */ } else if (path) acts.append(copyButton(t('Copy'), () => copy(id, path, label), { class: 'small' }));
  else if (!secret) acts.append(copyButton(t('Copy'), () => copyText(value, label), { class: 'small' }));
  return h('div', { class: 'row' }, h('span', { class: 'k' }, label), v, acts);
}

/** Digits and symbols of a shown password in their own colors, so that l and 1 can be told apart. */
function colored(text) {
  if (/\s/.test(text) || text.length > 128) return [text];
  return [...text].map((c) => h('span', { class: /\d/.test(c) ? 'dig' : /[\p{L}]/u.test(c) ? '' : 'sym' }, c));
}

function totpRow(d) {
  const codeEl = h('span', { class: 'totp' }, '······');
  const bar = h('i');
  const row = h('div', { class: 'row' }, h('span', { class: 'k' }, t('One-time code')), h('span', { class: 'v' }, codeEl, h('div', { class: 'bar' }, bar)), h('span', { class: 'acts' }, copyButton(t('Copy'), () => copy(d.id, 'totp', t('Code')), { class: 'small' })));
  let remaining = 0;
  const load = async () => {
    try {
      const r = await invoke('totp_code', { id: d.id });
      codeEl.textContent = r.code.replace(/^(\d{3})(\d+)$/, '$1 $2');
      remaining = r.remaining;
    } catch (err) {
      codeEl.textContent = String(err) === 'reprompt' ? '······' : t('invalid key');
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

function closeDetail() {
  Object.assign(S, { selected: null, detail: null, mode: 'view' });
  $('app').classList.remove('detail-open');
  renderList();
  renderDetail();
}

function renderDetail() {
  const el = $('detail');
  clearInterval(S.totpTimer);
  const d = S.detail;
  if (!d) {
    el.replaceChildren(h('p', { class: 'empty' }, S.items.length ? t('Select an item') : S.query ? t('Nothing found') : t('Nothing here yet')));
    $('app').classList.remove('detail-open');
    return;
  }
  if (S.mode === 'edit') return renderEdit(d);
  const el2 = [h('div', { class: 'head' },
    button('‹', closeDetail, { class: 'back', 'aria-label': t('Back') }),
    h('h2', { title: d.name }, displayTitle({ title: d.name, uri: ((d.login || {}).uris || [])[0], subtitle: (d.login || {}).username })),
    h('span', { class: 'acts' }, d.editable && !d.deleted ? button(d.favorite ? '★' : '☆', toggleFavorite, { title: t('Favorite'), 'aria-label': t('Favorite'), 'aria-pressed': d.favorite ? 'true' : 'false' }) : null,
    d.editable && !d.deleted ? button(t('Edit'), () => { S.mode = 'edit'; renderDetail(); }) : null)), d.type === 1 && !d.deleted ? typeRow(d) : null].filter(Boolean);
  el.replaceChildren(...el2, ...itemSections(d));
  showTarget();
  el.scrollTop = 0;
}

/** The sections of an item; `plain` leaves out everything that acts on the stored item (emergency access). */
function itemSections(d, plain) {
  const kids = [];
  const ty = TYPES[d.type] || TYPES[2];
  const sec = d[ty.key] || {};
  const p = (path) => (plain ? null : path);
  const main = ty.fields.filter(([f]) => f !== 'totp' || plain).map(([f, label, o]) => valueRow(t(label), sec[f], { secret: o && o.secret, id: d.id, path: p(ty.key && `${ty.key}.${f}`), mono: o && o.multiline })).filter(Boolean);
  if (d.type === 1 && sec.totp && !plain) main.push(totpRow(d));
  if (main.length) kids.push(section(t(ty.label), ...main));
  if (d.type === 1 && (sec.uris || []).length) kids.push(section(t('Websites'), ...sec.uris.map((u, i) => valueRow(i ? '' : t('Address'), u, { url: /^https?:\/\//i.test(u) }))));
  if (d.type === 1 && (sec.passkeys || []).length) {
    kids.push(section(t('Passkeys'), ...sec.passkeys.map((k) => h('div', { class: 'row' }, h('span', { class: 'v' }, k.rpId, h('span', { class: 'muted' }, `  ${[k.userName || k.userDisplayName, fmtDay(k.creationDate)].filter(Boolean).join(' · ')}`)),
      d.editable && !d.deleted && !plain ? h('span', { class: 'acts' }, twoStep(t('Remove'), () => removePasskey(d, k), { class: 'small danger' })) : null))));
  }
  if (d.notes) kids.push(section(t('Notes'), valueRow(t('Notes'), d.notes, { id: d.id, path: p('notes') })));
  if ((d.fields || []).length) {
    kids.push(section(t('Custom fields'), ...d.fields.map((f, i) => (f.type === 2
      ? h('div', { class: 'row' }, h('span', { class: 'k' }, f.name), h('span', { class: 'v' }, f.value === 'true' ? `☑ ${t('Yes')}` : `☐ ${t('No')}`))
      : valueRow(f.name || t('Field'), f.value, { secret: f.type === 1, id: d.id, path: p(`field.${i}`) })))));
  }
  if (plain) return kids;
  kids.push(attachmentsSection(d));
  if ((d.history || []).length) {
    kids.push(section(t('Password history'), ...d.history.slice().sort((a, b) => String(b.lastUsedDate || '').localeCompare(String(a.lastUsedDate || ''))).map((x) => valueRow(fmtDay(x.lastUsedDate) || t('Earlier'), x.password, { secret: true }))));
  }
  const folder = S.folders.find((f) => f.id === d.folderId);
  const meta = [S.accounts.length > 1 ? accountLabel(d.account) : null, folder ? t('Folder: {name}', { name: folder.name }) : null, d.organization ? t('Shared (organization)') : null, d.reprompt ? t('Asks for the master password') : null, d.revisionDate ? t('Changed {date}', { date: fmtDate(d.revisionDate) }) : null].filter(Boolean);
  if (meta.length) kids.push(note(meta.join(' · ')));
  if (d.editable) {
    const bw = (accountOf(d.account) || {}).kind === 'bitwarden';
    const trash = capsOf(d.account).trash;
    kids.push(h('div', { class: 'actions' }, ...(d.deleted
      ? [button(t('Restore'), () => act(() => invoke('restore_item', { id: d.id }), t('Restored'))), twoStep(t('Delete permanently'), () => act(() => invoke('purge_item', { id: d.id }), t('Deleted')))]
      : [button(t('Duplicate'), () => duplicate(d.id)), S.accounts.length > 1 ? button(t('Copy or move …'), () => copyDialog([d.id])) : null,
        capsOf(d.account).share ? button(t('Share …'), () => shareDialog(d.id, d.name, d.account, false)) : null,
        bw ? button(d.organization ? t('Collections …') : t('Share with organization …'), () => collectionsDialog(d)) : null,
        twoStep(trash ? t('Move to trash') : t('Delete permanently'), () => act(() => inv('delete_item', { id: d.id }), trash ? t('Moved to trash') : t('Deleted')))].filter(Boolean))));
  }
  return kids.filter(Boolean);
}

async function act(fn, done) {
  if (!(await attempt(fn, done))) return;
  S.selected = null;
  S.detail = null;
  await refresh();
}

async function changeDetail(change, done) {
  try {
    const id = await inv('save_item', { id: S.detail.id, item: { ...S.detail, ...change } });
    S.selected = id || S.selected;
    if (done) toast(done);
    await refresh();
    await loadDetail();
  } catch (err) { toast(err); }
}
const toggleFavorite = () => changeDetail({ favorite: !S.detail.favorite });
const removePasskey = (d, k) => changeDetail({ login: { ...d.login, removePasskeys: [k.credentialId] } }, t('Passkey removed'));

function attachmentsSection(d) {
  const list = d.attachments || [];
  const caps = capsOf(d.account);
  const canAdd = d.editable && !d.deleted && caps.attachments;
  if (!list.length && !canAdd) return null;
  const reload = async () => { await refresh(); await loadDetail(); };
  const rows = list.map((a) => h('div', { class: 'row' }, h('span', { class: 'v' }, a.fileName, h('span', { class: 'muted' }, a.sizeName ? `  ${a.sizeName}` : '')),
    h('span', { class: 'acts' }, button(t('Download'), () => attempt(async () => toast(t('Saved to {path}', { path: await inv('attachment_download', { id: d.id, attachment: a.id }) }))), { class: 'small' }),
      canAdd ? twoStep(t('Delete'), async () => { if (await attempt(() => inv('attachment_delete', { id: d.id, attachment: a.id }), t('File deleted'))) await reload(); }, { class: 'small danger' }) : null)));
  let add = null;
  if (canAdd) {
    const addFile = async (f) => {
      if (!f) return;
      if (f.size > 100 * 1024 * 1024) return toast(t('Files up to 100 MB can be added'));
      toast(t('Adding the file …'));
      if (await attempt(async () => inv('attachment_add', { id: d.id, name: f.name, data: await fileBase64(f) }), t('File added'))) await reload();
    };
    const file = h('input', { type: 'file', hidden: true, onchange: () => addFile(file.files[0]) });
    add = h('div', { class: 'row' }, button(t('Add file …'), () => file.click(), { class: 'small' }), file);
  }
  return section(t('Attachments'), ...rows, add);
}

// ---------- detail: edit ----------

function newItem(type) {
  const ty = TYPES[type];
  const item = { type, name: '', notes: '', favorite: S.view === 'favorites', folderId: S.view.startsWith('folder:') ? S.view.slice(7) : null, fields: [], editable: true };
  if (ty.key) item[ty.key] = Object.fromEntries(ty.fields.map(([f]) => [f, '']));
  if (type === 1) item.login.uris = [''];
  Object.assign(S, { selected: null, detail: item, mode: 'edit' });
  $('app').classList.add('detail-open');
  renderList();
  renderDetail();
}

/** Strength of a password as a small bar under its field. */
function strengthBar(input) {
  const bar = h('i');
  const text = h('span', { class: 'muted' });
  const names = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];
  let n = 0;
  const update = async () => {
    const mine = ++n;
    const s = input.value ? await invoke('password_strength', { text: input.value }) : -1;
    if (mine !== n) return;
    bar.style.width = `${(s + 1) * 20}%`;
    bar.className = `s${s}`;
    text.textContent = s < 0 ? '' : t(names[s]);
  };
  input.addEventListener('input', update);
  update();
  const el = h('span', { class: 'strength' }, h('span', { class: 'bar' }, bar), text);
  el.update = update;
  return el;
}

function renderEdit(d) {
  const ty = TYPES[d.type] || TYPES[2];
  const refs = {};
  const input = (key, label, value, o = {}) => {
    let el;
    if (o.select) el = h('select', null, ...(o.select.includes(value || '') ? o.select : [...o.select, value]).map((x) => h('option', { value: x, selected: x === (value || '') }, x || '—')));
    else if (o.multiline) el = h('textarea', { spellcheck: 'false' }, value || '');
    else el = h('input', { value: value || '', type: o.secret ? 'password' : 'text', spellcheck: 'false', autocomplete: 'off' });
    refs[key] = el;
    const extras = [];
    if (o.secret && !o.multiline) extras.push(button(t('Show'), (e) => { el.type = el.type === 'password' ? 'text' : 'password'; e.target.textContent = el.type === 'password' ? t('Show') : t('Hide'); }));
    const meter = o.gen ? strengthBar(el) : null;
    if (o.gen) extras.push(button(t('Generate'), () => generatorDialog((pw) => { el.value = pw; el.type = 'text'; meter.update(); })));
    if (o.user) extras.push(button(t('Generate'), () => usernameDialog((u) => { el.value = u; })));
    if (key === 'totp') extras.push(button(t('QR code …'), () => qrDialog((uri) => { el.value = uri; el.type = 'text'; })));
    return field(t(label), extras.length ? h('span', { class: 'inline' }, el, ...extras) : el, meter);
  };
  const sec = d[ty.key] || {};
  const name = h('input', { value: d.name || '', required: true, spellcheck: 'false' });
  const usable = writable().filter((a) => a.caps.types.includes(d.type));
  const folderOf = S.folders.find((f) => f.id === d.folderId);
  let account = d.id ? d.account : (folderOf && folderOf.account) || d.account || (usable.some((a) => a.key === S.account) ? S.account : (usable[0] || {}).key);
  const folder = h('select');
  const caps = () => capsOf(account);
  const fav = check(t('Favorite'), d.favorite);
  const reprompt = check(t('Ask for the master password'), d.reprompt);
  const drawAccount = () => {
    folder.replaceChildren(h('option', { value: '' }, t('No folder')), ...S.folders.filter((f) => f.account === account).map((f) => h('option', { value: f.id, selected: f.id === d.folderId }, f.name)), ...(caps().folders ? [h('option', { value: '+' }, t('New folder …'))] : []));
    reprompt.hidden = (accountOf(account) || {}).kind !== 'bitwarden';
  };
  let lastFolder = d.folderId || '';
  folder.addEventListener('change', () => {
    if (folder.value !== '+') { lastFolder = folder.value; return; }
    folder.value = lastFolder;
    folderDialog(null, account, async (id) => {
      const res = await invoke('list_items', { query: '', view: 'all', account: null, limit: 1 });
      S.folders = res.folders;
      d.folderId = id;
      lastFolder = id;
      drawAccount();
    });
  });
  const acctSel = !d.id && usable.length > 1 ? select(usable.map((a) => [a.key, a.email]), account, { onchange: (e) => { account = e.target.value; d.folderId = null; drawAccount(); drawCustom(); } }) : null;
  const notes = h('textarea', null, d.notes || '');
  const uris = (sec.uris && sec.uris.length ? sec.uris : ['']).slice();
  const uriBox = h('div', { class: 'edit' });
  const drawUris = () => uriBox.replaceChildren(...uris.map((u, i) => h('div', { class: 'inline' }, h('input', { value: u, placeholder: 'https://', spellcheck: 'false', 'aria-label': t('Address'), oninput: (e) => { uris[i] = e.target.value; } }), button('−', () => { uris.splice(i, 1); drawUris(); }, { 'aria-label': t('Remove') }))), button(t('Add address'), () => { uris.push(''); drawUris(); }, { class: 'small' }));
  drawUris();
  const custom = (d.fields || []).map((f) => ({ ...f }));
  const customBox = h('div', { class: 'edit' });
  const customRow = field(t('Custom fields'), customBox);
  const drawCustom = () => {
    customRow.hidden = !caps().fields && !custom.length;
    customBox.replaceChildren(...custom.map((f, i) => h('div', { class: 'fieldrow' },
      h('input', { value: f.name, placeholder: t('Name'), 'aria-label': t('Name'), oninput: (e) => { f.name = e.target.value; } }),
      f.type === 2 ? check(t('Yes'), f.value === 'true', (on) => { f.value = on ? 'true' : 'false'; })
        : h('input', { value: f.value || '', type: f.type === 1 ? 'password' : 'text', placeholder: t('Value'), 'aria-label': t('Value'), oninput: (e) => { f.value = e.target.value; } }),
      f.type === 3 ? h('span', { class: 'muted' }, t('Linked')) : select(FIELD_TYPES.map(([v, l]) => [v, t(l)]), f.type, { 'aria-label': t('Type'), onchange: (e) => { f.type = Number(e.target.value); if (f.type === 2) f.value = 'false'; drawCustom(); } }),
      button('−', () => { custom.splice(i, 1); drawCustom(); }, { 'aria-label': t('Remove') }))), button(t('Add field'), () => { custom.push({ name: '', value: '', type: 0 }); drawCustom(); }, { class: 'small' }));
  };
  drawAccount();
  drawCustom();
  const err = note('', { role: 'alert' });
  const save = h('button', { class: 'primary', type: 'submit' }, t('Save'));
  const typeFields = ty.fields.map(([f, label, o]) => input(f, label, sec[f], o || {}));
  const f = h('form', { class: 'edit', onsubmit: async (e) => {
    e.preventDefault();
    const item = { ...d, name: name.value, notes: notes.value, favorite: fav.input.checked, folderId: folder.value || null, fields: custom, reprompt: reprompt.input.checked };
    if (ty.key) item[ty.key] = { ...sec, ...Object.fromEntries(ty.fields.map(([k]) => [k, refs[k].value])) };
    if (d.type === 1) item.login.uris = uris.map((u) => u.trim()).filter(Boolean);
    save.disabled = true;
    err.textContent = t('Saving …');
    try {
      const id = await inv('save_item', { id: d.id || null, item, account: account || null });
      S.selected = id || d.id;
      S.mode = 'view';
      await refresh();
      if (!S.items.some((i) => i.id === (id || d.id))) S.selected = id || d.id; // saved into a view that does not show it
      await loadDetail();
      toast(t('Saved'));
    } catch (ex) {
      err.textContent = t(String(ex));
      err.scrollIntoView({ block: 'nearest' });
      save.disabled = false;
    }
  } },
  h('div', { class: 'head' }, h('h2', null, t(d.id ? 'Edit {type}' : 'New {type}', { type: t(ty.one) }))),
  field(t('Name'), name), ...typeFields,
  d.type === 4 && !d.id ? button(t('Fill with made-up data'), async () => { const s = await invoke('sample_identity'); for (const [k, v] of Object.entries(s)) if (refs[k]) refs[k].value = v; if (!name.value) name.value = `${s.firstName} ${s.lastName}`; }, { class: 'small' }) : null,
  d.type === 1 ? field(t('Websites'), uriBox) : null,
  field(t('Notes'), notes), customRow,
  acctSel ? field(t('Account'), acctSel) : null,
  h('div', { class: 'grid' }, field(t('Folder'), folder), h('div', null, fav, reprompt)),
  err,
  h('div', { class: 'actions' }, save, button(t('Cancel'), cancelEdit)));
  $('detail').replaceChildren(f);
  $('detail').scrollTop = 0;
  name.focus();
}

function cancelEdit() {
  S.mode = 'view';
  if (!S.detail || !S.detail.id) return closeDetail();
  renderDetail();
}

$('new').addEventListener('click', () => {
  const types = new Set(writable().filter((a) => !S.account || a.key === S.account).flatMap((a) => a.caps.types));
  if (!types.size) return toast(t('This account is read-only'));
  if (types.size === 1) return newItem([...types][0]);
  openModal(t('New item'), h('div', { class: 'actions' }, ...TYPE_ORDER.filter((n) => types.has(n)).map((n) => button(t(TYPES[n].label), () => { closeModal(); newItem(n); }))), h('div', { class: 'buttons' }, button(t('Cancel'), closeModal)));
});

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
  if ($('app').hidden || $('menu')) return;
  const mod = e.ctrlKey || e.metaKey;
  const key = e.key.toLowerCase();
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
  if (!$('modal').hidden) { if (e.key === 'Escape') closeModal(); return; }
  if (e.key === 'Escape' && $('app').classList.contains('side-open')) { drawer(false); return $('burger').focus(); }
  if (e.key === 'Escape') {
    if (S.mode === 'edit') return cancelEdit();
    if (S.marked.size) { S.marked.clear(); return renderList(); }
    if ($('q').value) { $('q').value = ''; S.query = ''; return refresh(); }
    closeDetail();
  } else if (mod && key === 'f') { e.preventDefault(); $('q').focus(); $('q').select(); }
  else if (mod && key === 'n' && S.mode !== 'edit') { e.preventDefault(); $('new').click(); }
  else if (mod && key === 'l') { e.preventDefault(); lockNow(); }
  else if (mod && key === 'r') { e.preventDefault(); syncNow(); }
  else if (mod && key === 'e' && S.mode === 'view' && S.detail && S.detail.editable && !S.detail.deleted) { e.preventDefault(); S.mode = 'edit'; renderDetail(); }
  else if (mod && key === 'g' && S.mode !== 'edit') { e.preventDefault(); generatorDialog(null); }
  else if (mod && key === 'a' && !typing) { e.preventDefault(); S.items.forEach((i) => S.marked.add(i.id)); renderList(); }
  else if (mod && /^[0-9]$/.test(key) && S.accounts.length > 1) { e.preventDefault(); const a = S.accounts[Number(key) - 1]; S.account = a ? a.key : null; setView('all'); }
  else if (mod && e.shiftKey && S.selected && S.detail && S.mode === 'view') {
    const map = { c: ['login.password', 'Password'], u: ['login.username', 'User name'], t: ['totp', 'Code'] };
    if (map[key]) { e.preventDefault(); copy(S.selected, map[key][0], t(map[key][1])); }
  } else if (e.key === 'Delete' && !typing && S.mode === 'view' && (S.marked.size || S.selected) && S.view !== 'trash') {
    bulk(S.marked.size ? [...S.marked] : [S.selected], 'trash');
  } else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && S.mode === 'view' && !(typing && document.activeElement.id !== 'q')) {
    e.preventDefault();
    const i = S.items.findIndex((x) => x.id === S.selected);
    const next = S.items[Math.max(0, Math.min(S.items.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) openItem(next.id).then(() => { const li = document.querySelector(`#list li[data-id="${CSS.escape(next.id)}"]`); if (li) li.scrollIntoView({ block: 'nearest' }); });
  }
});
// the page itself must never open a dropped file
for (const ev of ['dragover', 'drop']) window.addEventListener(ev, (e) => e.preventDefault());

// ---------- events from the core ----------

listen('ov:locked', (event) => {
  // nothing of the vault stays in the window
  if (!$('modal').hidden) closeModal();
  closeQuestions();
  closeMenu();
  if (event.payload === 'session') toast(t('Locked: the longest session time is over. Please sign in again.'));
  if (event.payload === 'tries') toast(t('Too many wrong attempts: everything was locked'));
  resetSecondFactor(); password.value = ''; Object.assign(S, { adding: false, account: null, mode: 'view' });
  fillAccounts().then(() => refresh());
});
// the protected settings became readable, for example after unlocking
listen('ov:settings', () => invoke('settings_get').then((s) => { setCopyOff(s.noCopy); if (!$('app').hidden && S.mode === 'view') renderDetail(); }));
listen('ov:sign-in', (event) => { startAdd(event.payload).then(focusForm); }); // a browser asks for a login of this account
listen('ov:changed', () => { if (!$('app').hidden) refresh().then(() => { if (S.selected && S.mode === 'view') loadDetail(); }); });
listen('ov:hello-unsafe', () => { refresh(); toast(t('Windows Hello no longer opens OmniVault after a restart, because Windows protects the key by software only. The settings tell more.')); });
// the first closing: say that OmniVault keeps running, above an open dialog, so that nothing typed there is lost
listen('ov:closing', () => {
  const answer = (tray) => () => { box.close(); invoke('close_choice', { tray }); };
  const box = h('dialog', { class: 'ask', id: 'closing', 'aria-label': t('OmniVault keeps running') }, h('h2', null, t('OmniVault keeps running')),
    note(t('Closing the window puts OmniVault into the notification area next to the clock, on Windows perhaps behind the small arrow. A click there opens it again, a right click can quit it. Starting OmniVault again opens it too.')),
    note(t('Open accounts stay unlocked there until OmniVault locks them after the time in the settings, or until you lock it.')),
    h('div', { class: 'buttons' }, button(t('Quit instead'), answer(false)), button(t('Keep running'), answer(true), { class: 'primary', autofocus: true })));
  box.addEventListener('keydown', (e) => e.stopPropagation());
  box.addEventListener('close', () => box.remove());
  document.body.append(box);
  box.showModal();
});
listen('ov:shown', (event) => {
  if ($('closing')) $('closing').close(); // closed again without an answer
  loadTarget();
  if ($('app').hidden) focusForm();
  else if (S.mode !== 'edit' && $('modal').hidden) { $('q').focus(); $('q').select(); }
  requestAnimationFrame(() => requestAnimationFrame(() => invoke('report_paint', { t0Us: event.payload })));
});

async function start() {
  const settings = await invoke('settings_get');
  setLanguage(settings.language);
  setCopyOff(settings.noCopy);
  fillKinds();
  await fillAccounts();
  await refresh();
  await invoke('ui_ready');
  updateBar(await invoke('update_status'));
  await askUpdates();
  // said once; the settings keep the hint
  if (settings.lockWithScreen && settings.canSeeScreenLock === false && !localStorage.getItem('ov.noScreenLock')) {
    localStorage.setItem('ov.noScreenLock', '1');
    toast(t('OmniVault cannot notice on this system when the screen is locked. It locks after the time in the settings, or by hand (Ctrl+L).'));
  }
}
start().catch((err) => { $('unlock').hidden = false; $('error').textContent = String(err); });
