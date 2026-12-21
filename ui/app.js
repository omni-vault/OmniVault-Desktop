'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const input = $('q');
const list = $('list');
const form = $('unlock');
const password = $('password');
const code = $('code');
let provider = null; // second-factor provider while that step is shown
let toastTimer = 0;

function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('on'), 2500);
}

// Focus the first empty field of the unlock form (the code field during the second-factor step).
function focusForm() {
  const field = provider !== null ? code : [$('server'), $('email'), password].find((f) => !f.value) || password;
  field.focus();
}

const edit = $('edit');
let editingId = null; // id of the item in the edit form, '' for a new one

function showLocked(locked) {
  form.hidden = !locked;
  $('bar').hidden = locked || !edit.hidden;
  list.hidden = locked || !edit.hidden;
  if (locked) edit.hidden = true;
  if (locked) {
    list.replaceChildren();
    focusForm();
  }
}

function button(label, id, field) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = label;
  b.addEventListener('click', async (e) => {
    e.stopPropagation();
    try {
      await invoke('copy_field', { id, field });
      toast(`${label} copied, clears in 30 s`);
    } catch (err) {
      toast(String(err));
    }
  });
  return b;
}

async function render(query) {
  const res = await invoke('list_items', { query });
  showLocked(res.locked);
  if (res.locked) return;
  const rows = res.items.map((item) => {
    const li = document.createElement('li');
    const text = document.createElement('div');
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = item.title;
    const user = document.createElement('span');
    user.className = 'user';
    user.textContent = item.user;
    text.append(title, user);
    const actions = document.createElement('div');
    actions.className = 'actions';
    if (item.user) actions.append(button('User', item.id, 'username'));
    if (item.password) actions.append(button('Password', item.id, 'password'));
    if (item.totp) actions.append(button('Code', item.id, 'totp'));
    li.append(text, actions);
    li.addEventListener('click', () => openEditor(item.id));
    return li;
  });
  list.replaceChildren(...rows);
  $('count').textContent = `${res.total} entries`;
}

const fieldIds = ['name', 'username', 'password', 'uri', 'totp', 'notes'];

async function openEditor(id) {
  $('editError').textContent = '';
  let f = { name: '', username: '', password: '', uri: '', totp: '', notes: '', editable: true };
  if (id) {
    try {
      f = await invoke('get_item', { id });
    } catch (err) {
      toast(String(err));
      return;
    }
  }
  editingId = id || '';
  for (const k of fieldIds) $(`f-${k}`).value = f[k] ?? '';
  $('f-password').type = 'password';
  $('show').textContent = 'Show';
  $('editTitle').textContent = id ? 'Edit login' : 'New login';
  $('save').disabled = !f.editable;
  $('delete').hidden = !id || !f.editable;
  if (!f.editable) $('editError').textContent = 'Offline: the vault is read-only.';
  edit.hidden = false;
  form.hidden = true;
  $('bar').hidden = true;
  list.hidden = true;
  $('f-name').focus();
}

function closeEditor() {
  for (const k of fieldIds) $(`f-${k}`).value = ''; // secrets do not stay in the page
  edit.hidden = true;
  return render(input.value);
}

$('new').addEventListener('click', () => openEditor(''));
$('cancel').addEventListener('click', closeEditor);
$('show').addEventListener('click', () => {
  const p = $('f-password');
  p.type = p.type === 'password' ? 'text' : 'password';
  $('show').textContent = p.type === 'password' ? 'Show' : 'Hide';
});
$('gen').addEventListener('click', async () => {
  $('f-password').value = await invoke('generate_password', { length: 20 });
  $('f-password').type = 'text';
  $('show').textContent = 'Hide';
});
edit.addEventListener('submit', async (e) => {
  e.preventDefault();
  const fields = Object.fromEntries(fieldIds.map((k) => [k, $(`f-${k}`).value]));
  $('save').disabled = true;
  $('editError').textContent = 'Saving …';
  try {
    await invoke('save_item', { id: editingId || null, fields });
    await closeEditor();
    toast('Saved');
  } catch (err) {
    $('editError').textContent = String(err);
  } finally {
    $('save').disabled = false;
  }
});
$('delete').addEventListener('click', async () => {
  const btn = $('delete');
  if (btn.textContent !== 'Really delete?') {
    // two-step confirmation without a modal dialog
    btn.textContent = 'Really delete?';
    setTimeout(() => (btn.textContent = 'Delete'), 4000);
    return;
  }
  btn.textContent = 'Delete';
  try {
    await invoke('delete_item', { id: editingId });
    await closeEditor();
    toast('Moved to trash');
  } catch (err) {
    $('editError').textContent = String(err);
  }
});

input.addEventListener('input', () => render(input.value));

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
    const r = await invoke('unlock', {
      server: $('server').value,
      email: $('email').value,
      password: password.value,
      provider,
      token: provider === null ? null : code.value,
    });
    if (r.status === 'twofactor') {
      // authenticator app (0) is preferred; otherwise e-mail (1)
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
    $('error').textContent = r.offline ? 'Offline: showing the last synced vault.' : r.skipped ? `${r.skipped} entries could not be read` : '';
    resetSecondFactor();
    input.value = '';
    await render('');
    input.focus();
  } catch (err) {
    $('error').textContent = String(err);
    if (provider !== null) code.value = '';
  } finally {
    go.disabled = false;
    if (done || provider === null) password.value = ''; // the password never stays in the page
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

$('lock').addEventListener('click', async () => {
  await invoke('lock');
  resetSecondFactor();
  await render('');
});

listen('ov:locked', () => {
  for (const k of fieldIds) $(`f-${k}`).value = '';
  edit.hidden = true;
  resetSecondFactor();
  password.value = '';
  render('');
});

// Each time the core shows the window: focus the search box and report the first painted frame.
listen('ov:shown', (event) => {
  if (!form.hidden) focusForm();
  else {
    input.focus();
    input.select();
  }
  requestAnimationFrame(() => requestAnimationFrame(() => invoke('report_paint', { t0Us: event.payload })));
});

invoke('saved_login').then((s) => {
  if (s.server !== undefined) $('server').value = s.server;
  if (s.email) $('email').value = s.email;
  return render('');
}).then(() => invoke('ui_ready'));
