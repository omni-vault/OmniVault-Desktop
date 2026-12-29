'use strict';
// New versions of OmniVault: the question what to do about them, the bar above everything, the dialog and the settings.

/** Shows the bar if an update needs the person. "Later" hides it until the next start or the next daily check. */
function updateBar(u) {
  const bar = $('update');
  bar.hidden = !u.show;
  if (!u.show) return;
  bar.replaceChildren(h('span', null, u.ready ? t('OmniVault {version} is ready to be installed', { version: u.found.version }) : t('OmniVault {version} is available', { version: u.found.version })),
    button(t('Later'), () => { bar.hidden = true; }, { class: 'small' }), button(t('Update …'), () => updateDialog(), { class: 'small primary' }));
}

/** The three ways to deal with updates, side by side and with what they mean. Without a value none is selected. */
function updateChoice(value, access, onchange) {
  const options = [
    ['auto', t('Automatically in the background'), access === 'admin' ? t('OmniVault asks GitHub once a day and loads new versions by itself. It is installed for all users here, so Windows asks for administrator rights before each one; OmniVault tells you when it is ready.')
      : t('OmniVault asks GitHub once a day and loads new versions by itself. They are installed when OmniVault starts or rests locked in the tray, without a question. Security holes are closed soon, but you do not check a version before it runs.')],
    ['notify', t('Only tell me'), t('OmniVault asks GitHub once a day and tells you about new versions. You decide about each one; until then known security holes stay open.')],
    ['off', t('Do not look for updates'), t('OmniVault never asks by itself, so GitHub learns nothing. You have to look for new versions yourself; until then known security holes stay open.')],
  ];
  const box = h('div', { role: 'radiogroup', 'aria-label': t('Updates') }, ...options.map(([v, label, what]) => {
    const input = h('input', { type: 'radio', name: 'updateMode', value: v, checked: v === value, onchange: () => { box.value = v; if (onchange) onchange(); } });
    return h('label', { class: 'check option' }, input, h('span', null, label, h('span', { class: 'muted block' }, what)));
  }));
  box.value = value || '';
  return box;
}
const updatePrivacy = () => note(t('When OmniVault asks, GitHub sees your IP address, but nothing about you or your accounts. Only versions signed with the offline key of the project are installed.'));

/** Asked once, at the first start, unless an installer has already asked. Until the answer OmniVault does not connect. */
async function askUpdates() {
  const u = await invoke('update_status');
  if (!u.supported || u.mode) return;
  const save = button(t('Save'), async () => { if (await attempt(() => invoke('settings_set', { value: { updateMode: choice.value } }))) closeModal(); }, { class: 'primary', disabled: true });
  const choice = updateChoice('', u.access, () => { save.disabled = false; });
  openModal(t('How should OmniVault be updated?'), choice, updatePrivacy(), note(t('You can change this in the settings at any time.')),
    h('div', { class: 'buttons' }, button(t('Decide later'), closeModal), save));
  // a focus ring on the first option would look like a recommendation
  $('modalBox').tabIndex = -1;
  $('modalBox').focus();
}

async function updateDialog() {
  const u = await invoke('update_status');
  if (!u.found) return;
  const vars = { version: u.found.version, date: fmtDay(u.found.date) };
  const page = button(t('Open the download page'), () => attempt(() => invoke('open_url', { url: u.page })));
  if (u.access === 'no') {
    openModal(t('Update OmniVault'), note(t('Version {version} of {date} is available.', vars)),
      note(t('OmniVault cannot replace its own files here. Please install the new version yourself and take it only from this page.')), closeRow(page));
    return;
  }
  const status = note('', { role: 'status' });
  const go = button(t('Install and restart'), async () => {
    go.disabled = later.disabled = true;
    status.textContent = t('The update is being downloaded and checked …');
    if (!(await attempt(() => invoke('update_install')))) { status.textContent = ''; go.disabled = later.disabled = false; }
  }, { class: 'primary' });
  const later = button(t('Later'), closeModal);
  openModal(t('Update OmniVault'), note(t('Version {version} of {date} is available.', vars)),
    note(t('OmniVault installs only what was signed with the offline key of the project. It closes, starts again and is locked then. Save open changes first. Your accounts and settings stay.')),
    u.access === 'admin' && note(t('OmniVault is installed for all users, so Windows asks for administrator rights. If you refuse, the present version stays as it is.')),
    status, h('div', { class: 'buttons' }, later, go));
}

/** Version, last check and the choice. */
function updateSection(u, choice) {
  if (!u.supported) return section(t('Updates'), note(t('Version {version}. This build does not look for updates.', { version: u.version })));
  const state = u.found ? (u.ready ? t('OmniVault {version} is ready to be installed', { version: u.found.version }) : t('OmniVault {version} is available', { version: u.found.version }))
    : u.checked ? t('Last checked: {date}', { date: fmtDate(u.checked * 1000) }) : t('Not checked yet');
  const again = async () => { const y = $('modalBox').scrollTop; await settingsDialog(); $('modalBox').scrollTop = y; };
  const look = button(t('Check now'), async () => {
    look.disabled = true;
    const ok = await attempt(async () => { const n = await invoke('update_check'); updateBar(n); if (!n.found) toast(t('OmniVault is up to date')); });
    if (!look.isConnected) return;
    if (ok) await again(); else look.disabled = false;
  });
  return section(t('Updates'), h('div', { class: 'row' }, h('span', { class: 'v' }, t('Version {version}', { version: u.version }), h('span', { class: 'muted block' }, state)), u.found ? button(t('Update …'), updateDialog, { class: 'primary' }) : look),
    u.stale && note(t('The last successful check was more than 30 days ago. Without updates known security holes stay open. Something may also be blocking the check: look at the download page.'), { class: 'note warn' }),
    u.stale && h('div', { class: 'row' }, button(t('Open the download page'), () => attempt(() => invoke('open_url', { url: u.page })))),
    choice, updatePrivacy(),
    u.access === 'yes' && note(t('Your user account may change the folder of OmniVault. So updates can be installed here, but other programs that you start could change OmniVault as well.')));
}

listen('ov:update', (event) => updateBar(event.payload));
