'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const input = document.getElementById('q');
const list = document.getElementById('list');
const count = document.getElementById('count');
const bar = document.getElementById('bar');
const form = document.getElementById('unlock');
const error = document.getElementById('error');
const password = document.getElementById('password');

function showLocked(locked) {
  form.hidden = !locked;
  bar.hidden = locked;
  list.hidden = locked;
  if (locked) {
    list.replaceChildren();
    (document.getElementById('email').value ? password : document.getElementById('server')).focus();
  } else {
    input.focus();
  }
}

async function render(query) {
  const res = await invoke('list_items', { query });
  showLocked(res.locked);
  if (res.locked) return;
  const rows = res.items.map((item) => {
    const li = document.createElement('li');
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = item.title;
    const user = document.createElement('span');
    user.className = 'user';
    user.textContent = item.user;
    li.append(title, user);
    return li;
  });
  list.replaceChildren(...rows);
  count.textContent = `${res.total} entries`;
}

input.addEventListener('input', () => render(input.value));

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const go = document.getElementById('go');
  go.disabled = true;
  error.textContent = 'Unlocking …';
  try {
    const r = await invoke('unlock', {
      server: document.getElementById('server').value,
      email: document.getElementById('email').value,
      password: password.value,
    });
    error.textContent = r.skipped ? `${r.skipped} entries could not be read` : '';
    input.value = '';
    await render('');
  } catch (err) {
    error.textContent = String(err);
  } finally {
    password.value = ''; // the password never stays in the page
    go.disabled = false;
  }
});

document.getElementById('lock').addEventListener('click', async () => {
  await invoke('lock');
  await render('');
});

// Each time the core shows the window: focus the search box and report the first painted frame.
listen('ov:shown', (event) => {
  if (!form.hidden) password.focus();
  else {
    input.focus();
    input.select();
  }
  requestAnimationFrame(() => requestAnimationFrame(() => invoke('report_paint', { t0Us: event.payload })));
});

render('').then(() => invoke('ui_ready'));
