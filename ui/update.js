'use strict';
// New versions of OmniVault: the bar above everything, the dialog and the part of the settings.

/** Shows the bar while an update waits. "Later" hides it until the next start or the next daily check. */
function updateBar(u) {
  const bar = $('update');
  bar.hidden = !u.found;
  if (!u.found) return;
  bar.replaceChildren(h('span', null, t('OmniVault {version} is available', { version: u.found.version })),
    button(t('Later'), () => { bar.hidden = true; }, { class: 'small' }), button(t('Update …'), () => updateDialog(), { class: 'small primary' }));
}

async function updateDialog() {
  const u = await invoke('update_status');
  if (!u.found) return;
  const vars = { version: u.found.version, date: fmtDay(u.found.date) };
  const page = button(t('Open the download page'), () => attempt(() => invoke('open_url', { url: u.page })));
  if (!u.canInstall) {
    openModal(t('Update OmniVault'), note(t('Version {version} of {date} is available.', vars)),
      note(t('OmniVault may not change its own folder. That protects it from other programs, but you have to install the new version yourself. Take it only from this page.')), closeRow(page));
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
    status, h('div', { class: 'buttons' }, later, go));
}

/** Version, last check and the switch for the daily check. */
function updateSection(u, daily) {
  if (!u.supported) return section(t('Updates'), note(t('Version {version}. This build does not look for updates.', { version: u.version })));
  const state = u.found ? t('OmniVault {version} is available', { version: u.found.version }) : u.checked ? t('Last checked: {date}', { date: fmtDate(u.checked * 1000) }) : t('Not checked yet');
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
    daily, note(t('OmniVault asks GitHub for the newest version. GitHub sees your IP address, but nothing about you or your accounts. Nothing is installed without your consent. Without the check you do not learn about fixed security holes.')),
    u.canInstall && note(t('Your user account may change the folder of OmniVault. So updates can be installed here, but other programs that you start could change OmniVault as well.')));
}

listen('ov:update', (event) => updateBar(event.payload));
