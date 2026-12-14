// What only the signed-in admin sees on Projects and Demos: a "..." menu on each card to hide or
// unhide it, and, when Settings hides hidden items, a "Show N hidden" button that asks first.
//
// Settings live in Firestore at settings/admin (only the admin's Google sign-in can read or write
// it, see site-data/firebase/firestore.rules), so they follow every device he signs in on:
//   { hideHidden: true, hidden: { project: { id: name }, demo: { id: name } } }
// Hiding here changes what's listed for the signed-in admin; it doesn't remove anything for anyone else.

import { maybeSignedIn, readSettings, writeSettings } from './auth.js';

const DEFAULTS = { hideHidden: true, hidden: { project: {}, demo: {} } };
const tidy = (s = {}) => ({ hideHidden: s.hideHidden !== false, hidden: { project: { ...(s.hidden?.project || {}) }, demo: { ...(s.hidden?.demo || {}) } } });

let cached = null;

// The admin's settings, or null when this device isn't signed in as the admin.
export async function adminSettings() {
  if (cached) return cached;
  if (!maybeSignedIn()) return null;
  try {
    const s = await readSettings();
    return (cached = s === false ? null : tidy(s ?? DEFAULTS));
  } catch {
    return null;
  }
}

async function save(next) {
  await writeSettings(next);
  cached = tidy(next);
  return cached;
}

export async function setHidden(kind, id, name, hidden) {
  const s = tidy(await adminSettings());
  if (hidden) s.hidden[kind][id] = name || id;
  else delete s.hidden[kind][id];
  return save(s);
}

export async function setHideHidden(on) {
  const s = tidy(await adminSettings());
  s.hideHidden = Boolean(on);
  return save(s);
}

// ---------- page pieces ----------

let menuCount = 0;

// A "..." button with a native popover menu holding Hide or Unhide.
function menu(kind, id, name, isHidden, onPick) {
  const wrap = document.createElement('span');
  wrap.className = 'admin-menu';
  const pop = `admin-menu-${++menuCount}`;
  wrap.innerHTML =
    `<button type="button" class="admin-dots" popovertarget="${pop}" aria-label="Options for ${esc(name)}">…</button>` +
    `<div id="${pop}" popover class="admin-pop" role="menu"><button type="button" role="menuitem">${isHidden ? 'Unhide' : 'Hide'}</button></div>`;
  const panel = wrap.querySelector('[popover]');
  const button = wrap.querySelector('.admin-dots');
  // Place the menu under its button (anchor positioning isn't everywhere yet).
  panel.addEventListener('toggle', (e) => {
    if (e.newState !== 'open') return;
    const r = button.getBoundingClientRect();
    panel.style.top = `${r.bottom + 6}px`;
    panel.style.left = `${Math.max(8, r.right - panel.offsetWidth)}px`;
  });
  panel.querySelector('[role=menuitem]').addEventListener('click', async (e) => {
    e.target.disabled = true;
    panel.hidePopover();
    await onPick(!isHidden);
  });
  // Keep a click on the menu from following a link around the card.
  wrap.addEventListener('click', (e) => e.stopPropagation());
  return wrap;
}

let dialog = null;
// Asks before showing what Settings hides. Resolves true to show them.
export function confirmShowHidden(count) {
  if (!dialog) {
    dialog = document.createElement('dialog');
    dialog.className = 'card admin-confirm';
    dialog.innerHTML =
      '<form method="dialog"><h2>Show hidden items?</h2><p class="muted"></p>' +
      '<div class="admin-confirm-actions"><button class="button" value="no">Keep hidden</button><button class="button primary" value="yes">Show them</button></div>' +
      '<p class="muted admin-confirm-note">This only changes this page view. Settings stay the same; change them on your <a href="/account/">account page</a>.</p></form>';
    document.body.append(dialog);
  }
  dialog.querySelector('p').textContent = `Your settings hide ${count} item${count === 1 ? '' : 's'} on this page.`;
  return new Promise((resolve) => {
    dialog.onclose = () => resolve(dialog.returnValue === 'yes');
    dialog.returnValue = '';
    dialog.showModal();
  });
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Adds the admin's menus to a list of cards and applies the hide setting.
//   cards: [{ el, kind, id, name, slot }] where slot is the element the "..." goes in
//   bar:   an element to hold the "Show N hidden" button
// Returns a function that re-applies after a change.
export function adminCards(settings, cards, bar) {
  let shown = false; // the page-view override
  const apply = () => {
    let hiddenCount = 0;
    for (const c of cards) {
      const isHidden = Boolean(settings.hidden[c.kind][c.id]);
      if (isHidden) hiddenCount++;
      c.el.classList.toggle('is-hidden-item', isHidden);
      c.el.hidden = isHidden && settings.hideHidden && !shown;
      c.slot.querySelector('.admin-menu')?.remove();
      c.el.querySelector('.hidden-badge')?.remove();
      if (isHidden) {
        const badge = document.createElement('span');
        badge.className = 'hidden-badge';
        badge.textContent = 'Hidden';
        (c.el.querySelector('h2, h3') || c.slot).append(badge);
      }
      c.slot.append(
        menu(c.kind, c.id, c.name, isHidden, async (hide) => {
          settings = await setHidden(c.kind, c.id, c.name, hide);
          apply();
        }),
      );
    }
    bar.innerHTML = '';
    if (hiddenCount && settings.hideHidden && !shown) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'button admin-show';
      b.textContent = `Show ${hiddenCount} hidden`;
      b.addEventListener('click', async () => {
        if (await confirmShowHidden(hiddenCount)) {
          shown = true;
          apply();
        }
      });
      bar.append(b);
    } else if (hiddenCount && settings.hideHidden && shown) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'button admin-show';
      b.textContent = 'Hide them again';
      b.addEventListener('click', () => {
        shown = false;
        apply();
      });
      bar.append(b);
    }
  };
  apply();
  return apply;
}
