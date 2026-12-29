'use strict';
// The window in which the user confirms a login for a connected browser. The browser learns nothing before that.

/** Nobody can read the window faster; somebody who is typing or clicking elsewhere must not confirm by accident. */
const SETTLE = 700;

let view = null;
let chosen = null;
let ready = false;
let timer = 0;

/** Stands under the chosen item, so that a warning is never out of sight. */
const advice = h('div', { id: 'advice', 'aria-live': 'polite' });

/** The start of a long name matters least: what counts is the domain at its end. */
const short = (sub) => (sub.length > 60 ? `…\u2060${sub.slice(-60)}` : sub);
const place = (p) => [h('span', { class: 'muted' }, `${p.secure ? '' : 'http://'}${short(p.sub)}`), h('strong', null, p.domain), p.port ? h('span', { class: 'muted' }, `:${p.port}`) : null];
const hostText = (p) => `${short(p.sub)}${p.domain}${p.port ? `:${p.port}` : ''}`;

/** Confirming counts only after the window was in front for a moment. */
function settle() {
  ready = false;
  clearTimeout(timer);
  timer = setTimeout(() => { ready = true; update(); }, SETTLE);
  update();
}

function update() {
  const item = view && view.items.find((i) => i.id === chosen);
  $('confirm').disabled = !ready || !item;
  $('confirm').textContent = item && item.fit === 'other' ? t('Fill in anyway') : t('Fill in');
}

function advise() {
  const item = view.items.find((i) => i.id === chosen);
  const target = view.frame || view.page;
  const box = advice;
  box.className = item && item.fit === 'other' ? 'warnbox' : '';
  if (!item || item.fit === 'fits') return box.replaceChildren(...(item && item.reprompt ? [password()] : []));
  if (item.fit === 'unknown') {
    const bind = item.write && !view.foreign ? check(t('Store {domain} as the address of this item', { domain: hostText(target) }), false) : null;
    if (bind) bind.input.id = 'bind';
    return box.replaceChildren(...[note(t('This item has no address, so OmniVault cannot check whether it belongs to this page. Compare the address yourself.')), bind, item.reprompt && password()].filter(Boolean));
  }
  const why = item.http ? t('This page is not encrypted (http), but the item is stored for https. Others in the network could read the password.')
    : view.foreign ? t('The login form comes from another site than the page around it.')
      : t('This item belongs to another address. The page may be a forgery that wants your password.');
  return box.replaceChildren(...[h('p', null, h('strong', null, why)),
    h('p', null, `${t('This page:')} `, h('b', null, hostText(target))),
    h('p', null, `${t('Stored in the item:')} `, h('b', null, item.uris.join(', '))),
    item.reprompt && password()].filter(Boolean));
}

const password = () => field(t('Master password'), h('input', { id: 'master', type: 'password', autocomplete: 'off' }));

function choose(id) {
  if (chosen !== id) { chosen = id; settle(); }
  advise();
  for (const b of $('choices').querySelectorAll('[data-id]')) {
    b.setAttribute('aria-checked', String(b.dataset.id === id));
    if (b.dataset.id !== id) continue;
    b.after(advice);
    advice.scrollIntoView({ block: 'nearest' });
  }
  update();
}

const FITS = { unknown: () => t('No address'), other: () => t('Other address') };

function draw() {
  const target = view.frame || view.page;
  $('who').textContent = t('{browser} asks for a login for', { browser: view.browser });
  $('where').replaceChildren(...place(target).filter(Boolean));
  const notes = [view.frame && t('The form is embedded in {page}.', { page: hostText(view.page) }), target.punycode && t('This name contains special characters. Compare it closely.')].filter(Boolean);
  $('around').textContent = notes.join(' ');
  $('around').hidden = !notes.length;
  const rows = view.items.map((i) => h('button', { type: 'button', role: 'radio', 'aria-checked': 'false', 'data-id': i.id, onclick: () => choose(i.id) },
    h('span', { class: 'main' }, h('span', { class: 'title' }, i.title), h('span', { class: 'sub' }, [i.user, view.several && i.account].filter(Boolean).join(' · '))),
    i.fit !== 'fits' && h('span', { class: i.fit === 'other' ? 'tag warn' : 'tag' }, FITS[i.fit]())));
  const empty = !view.accounts ? t('This browser may not use any account yet. Choose accounts in OmniVault under “Settings → Browsers”.')
    : $('find').value.trim() ? t('Nothing found') : t('No login for this address. You can search for another one.');
  $('choices').replaceChildren(...(rows.length ? rows : [note(empty)]), view.total > view.items.length ? note(t('{n} more. Search to narrow it down.', { n: view.total - view.items.length })) : '');
  $('find').hidden = !view.accounts;
  if (!view.items.some((i) => i.id === chosen)) chosen = null;
  if (!chosen && view.items.length === 1 && view.items[0].fit === 'fits') choose(view.items[0].id);
  else choose(chosen);
}

let asked = 0;
async function load() {
  const n = ++asked;
  const v = await invoke('fill_view', { query: $('find').value });
  if (n !== asked) return;
  if (!v) { $('fill').hidden = true; return; } // answered, or locked again: the core closes this window
  view = v;
  $('fill').hidden = false;
  draw();
}

const refuse = () => view && invoke('fill_refuse', { no: view.no });

async function confirm() {
  if (!ready || !chosen) return;
  ready = false;
  update();
  const master = $('master');
  try {
    if (master) await invoke('verify_master', { password: master.value, id: chosen });
    await invoke('fill_choose', { no: view.no, id: chosen, bind: !!($('bind') && $('bind').checked) });
  } catch (err) {
    toast(String(err) === 'reprompt' ? t('Not opened: the master password is needed') : err);
    if (master) { master.value = ''; master.focus(); }
    settle();
  }
}

$('refuse').addEventListener('click', refuse);
$('confirm').addEventListener('click', confirm);
$('disconnect').addEventListener('click', () => {
  openModal(t('Disconnect this browser?'), note(t('It then gets nothing from OmniVault until you connect it again. Do this if you did not start this request yourself.')),
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Disconnect'), () => invoke('fill_disconnect', { no: view.no }), { class: 'danger' })));
});
$('find').addEventListener('input', load);
// Enter never confirms: it could belong to what the user was typing when the window appeared
document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !(e.target.id === 'refuse' || e.target.id === 'disconnect' || $('modal').contains(e.target) || e.target.role === 'radio')) e.preventDefault();
  if (e.key === 'Escape') { if ($('modal').hidden) refuse(); else closeModal(); }
});
window.addEventListener('focus', settle);

(async () => {
  setLanguage((await invoke('settings_get')).language);
  $('find').placeholder = t('Search all logins');
  $('find').setAttribute('aria-label', t('Search all logins'));
  $('choices').setAttribute('aria-label', t('Items'));
  $('disconnect').textContent = t('Disconnect browser …');
  $('refuse').textContent = t('Refuse');
  settle();
  await load();
  $('refuse').focus();
})();
