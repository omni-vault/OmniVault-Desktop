'use strict';
// Auto-type: shows the window that would be typed into, asks before a new one, and the options of an item.

let typing = { supported: true, window: null };

const windowName = (w) => (w.name && w.title && w.name !== w.title ? `${w.name} – ${w.title}` : w.title || w.name || t('Unknown program'));

/** Asks the core for the window that was active before OmniVault, and shows it. */
async function loadTarget() {
  typing = (await invoke('autotype_target', { id: null }).catch(() => null)) || { supported: false, window: null };
  showTarget();
}

function showTarget() {
  const w = typing.window;
  const text = w ? t('Type into: {window}', { window: windowName(w) }) : t('Auto-type');
  for (const b of document.querySelectorAll('.typeInto')) { b.textContent = text; b.title = text; }
  // Enter in the search box types at once if the program is known, so the window is named beforehand
  const it = S.items.find((i) => i.id === S.selected) || S.items[0];
  const hint = $('typeHint');
  hint.hidden = !(w && S.query && it && it.type === 1 && S.view !== 'trash');
  hint.textContent = hint.hidden ? '' : t('Enter types “{item}” into: {window}', { item: displayTitle(it), window: windowName(w) });
}

/** The row in the detail view. */
function typeRow(d) {
  return h('div', { class: 'typeRow' },
    button(t('Auto-type'), () => autotype(d.id), { class: 'typeInto ell' }),
    button(t('Options'), () => typeOptions(d.id), { 'aria-label': t('Auto-type options') }));
}

const typeLimits = () => note(t('OmniVault does not see which field is active: put the cursor into the user name field first. If another window comes to the front while typing, it stops, but a few characters can still end up there.'));

function enterCheck(id, on) {
  const box = check(t('Press Enter at the end (for this item)'), on);
  return [box, note(t('Without Enter you can check where the text went before you send it. With Enter, a password typed into the wrong field is sent at once, for example in a chat.'))];
}

/** Types the login of an item into the window shown; asks first unless this program is confirmed for the item. */
async function autotype(id) {
  try {
    const a = await invoke('autotype_target', { id });
    const shown = typing.window;
    typing = a;
    showTarget();
    if (!a.supported) return typeOptions(id);
    if (!a.window) return toast('Auto-type needs a target: click into the window you want to fill, then open OmniVault again.');
    const same = shown && shown.id === a.window.id;
    if (!a.known || !same) return confirmTarget(id, a);
    await inv('autotype', { id, window: a.window, confirmed: false, remember: false });
  } catch (err) { toast(err); }
}

function confirmTarget(id, a) {
  const w = a.window;
  const [enter, enterNote] = enterCheck(id, a.enter);
  const remember = w.kind === 'program' && !a.known ? check(t('Do not ask again for this item and this program'), true) : null;
  const why = {
    browser: 'This is a browser. OmniVault sees only the title of the page, and a fake page can choose any title. Compare the address yourself, or better use the OmniVault extension, which checks it. That is why you are asked every time.',
    shared: 'This program can show very different things, for example other computers or other programs. That is why you are asked every time.',
  }[w.kind];
  openModal(t('Type into this window?'),
    h('div', { class: 'target' }, h('strong', null, w.title || t('Window without a title')), h('span', { class: 'muted block' }, w.program || t('Unknown program'))),
    note(t('User name, Tab and password are typed there.')),
    why && h('p', { class: 'warn' }, t(why)),
    remember, enter, enterNote, typeLimits(),
    h('div', { class: 'buttons' }, button(t('Cancel'), closeModal), button(t('Type now'), async () => {
      closeModal();
      await attempt(async () => {
        if (enter.input.checked !== a.enter) await invoke('autotype_options', { id, enter: enter.input.checked, forget: null });
        await inv('autotype', { id, window: w, confirmed: true, remember: !!remember && remember.input.checked });
      });
    }, { class: 'primary' })));
  // Enter in the search box must not confirm by accident when the key is held down
  $('modalBox').querySelector('.buttons button').focus();
}

async function typeOptions(id) {
  const a = await invoke('autotype_target', { id });
  if (!a.supported) return openModal(t('Auto-type options'), note(t('Auto-type is off on this system: it does not tell OmniVault which window is active, so a password could end up in the wrong one. On Linux this is the case with Wayland.')), closeRow());
  const [enter, enterNote] = enterCheck(id, a.enter);
  enter.input.addEventListener('change', () => attempt(() => invoke('autotype_options', { id, enter: enter.input.checked, forget: null })));
  openModal(t('Auto-type options'), enter, enterNote,
    section(t('Confirmed programs for this item'), a.programs.length ? null : note(t('None yet. OmniVault asks before it types into a new program.')),
      ...a.programs.map((p) => h('div', { class: 'row' }, h('span', { class: 'v' }, p), h('span', { class: 'acts' }, button(t('Remove'), async () => {
        if (await attempt(() => invoke('autotype_options', { id, enter: null, forget: p }))) typeOptions(id);
      }, { class: 'small' }))))),
    typeLimits(), closeRow());
}

window.addEventListener('focus', () => loadTarget());
