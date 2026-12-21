'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const input = document.getElementById('q');
const list = document.getElementById('list');
const count = document.getElementById('count');

async function render(query) {
  const res = await invoke('list_items', { query });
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

// Each time the core shows the window: focus the search box and report the first painted frame.
listen('ov:shown', (event) => {
  input.focus();
  input.select();
  requestAnimationFrame(() => requestAnimationFrame(() => invoke('report_paint', { t0Us: event.payload })));
});

render('').then(() => invoke('ui_ready'));
