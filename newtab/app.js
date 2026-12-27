'use strict';
const byId = (id) => document.getElementById(id);
const settings = byId('settings'),
  editor = byId('editor');
const storeKey = 'foxedge-home-v1';
const presets = [
  ['YouTube', 'https://www.youtube.com/'],
  ['Gmail', 'https://mail.google.com/'],
  ['GitHub', 'https://github.com/'],
  ['Netflix', 'https://www.netflix.com/'],
];
const icons = {
  'youtube.com':
    '<rect x="1" y="4.4" width="22" height="15.2" rx="4.8" fill="#ff1835"/><path d="M10 8.6 16 12 10 15.4Z" fill="white"/>',
  'mail.google.com':
    '<path fill="#4285f4" d="M2 6 6 9v11H3q-1 0-1-1Z"/><path fill="#34a853" d="M22 6 18 9v11h3q1 0 1-1Z"/><path fill="#ea4335" d="M6 5.5 12 10l6-4.5V11l-6 4.5L6 11Z"/><path fill="#fbbc04" d="m18 5.5 1-.75q3-2 3 1V8l-4 3Z"/><path fill="#c5221f" d="m6 5.5-1-.75q-3-2-3 1V8l4 3Z"/>',
  'github.com':
    '<path fill="#f4f5f8" d="M12 1a11 11 0 0 0-3.48 21.44c.55.1.75-.24.75-.53v-2.03c-3.06.66-3.71-1.3-3.71-1.3-.5-1.27-1.22-1.61-1.22-1.61-1-.68.08-.67.08-.67 1.1.08 1.69 1.14 1.69 1.14.98 1.68 2.58 1.19 3.21.91.1-.71.39-1.19.7-1.46-2.44-.28-5.01-1.22-5.01-5.44 0-1.2.43-2.19 1.13-2.96-.11-.28-.49-1.4.11-2.91 0 0 .92-.3 3.03 1.13a10.5 10.5 0 0 1 5.5 0c2.09-1.43 3.02-1.13 3.02-1.13.59 1.51.22 2.63.11 2.91.7.77 1.13 1.76 1.13 2.96 0 4.23-2.57 5.16-5.02 5.43.4.34.75 1.01.75 2.04v2.99c0 .29.19.64.76.53A11 11 0 0 0 12 1Z"/>',
  'netflix.com':
    '<path fill="#b20710" d="M6 2h4v19l-4 .7Zm8 0h4v19.7l-4-.6Z"/><path fill="#ff1729" d="M6 2h4l8 19.7-4.2-.6Z"/>',
};
function el(tag, cls, txt) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (txt !== undefined) node.textContent = txt;
  return node;
}
const defaults = () => ({
  links: presets.map(([title, url]) => ({ title, url })),
  font: 'manrope',
  glow: true,
  show: true,
  intro: true,
});
function load() {
  try {
    const obj = JSON.parse(localStorage.getItem(storeKey));
    if (!obj || !Array.isArray(obj.links)) return defaults();
    return {
      links: obj.links
        .filter(
          (x) => typeof x?.title === 'string' && typeof x.url === 'string' && !!webAddress(x.url),
        )
        .slice(0, 10)
        .map((x) => ({ title: x.title, url: webAddress(x.url) })),
      font: ['manrope', 'system', 'mono'].includes(obj.font) ? obj.font : 'manrope',
      glow: obj.glow !== false,
      show: obj.show !== false,
      intro: obj.intro !== false,
    };
  } catch {
    return defaults();
  }
}
let state = load(),
  index = -1,
  timer;
function save() {
  try {
    localStorage.setItem(storeKey, JSON.stringify(state));
  } catch {
    const toast = byId('notice');
    toast.textContent = 'Could not save settings on this device.';
    toast.hidden = false;
    clearTimeout(timer);
    timer = setTimeout(() => (toast.hidden = true), 4000);
  }
  render();
}
function edit(i = -1) {
  index = i;
  byId('editorTitle').textContent = i < 0 ? 'Add shortcut' : 'Edit shortcut';
  byId('name').value = state.links[i]?.title || '';
  byId('url').value = state.links[i]?.url || '';
  byId('url').setCustomValidity('');
  byId('remove').hidden = i < 0;
  editor.showModal();
  byId('name').focus();
}
function render() {
  document.documentElement.classList.toggle('flat', !state.glow);
  document.documentElement.dataset.font = state.font;
  document.documentElement.dataset.intro = state.intro ? 'on' : 'off';
  byId('glow').checked = state.glow;
  byId('show').checked = state.show;
  byId('intro').checked = state.intro;
  byId('font').value = state.font;
  const links = byId('links'),
    rows = byId('rows');
  links.hidden = byId('manage').hidden = !state.show;
  links.replaceChildren();
  rows.replaceChildren();
  state.links.forEach(({ title, url }, i) => {
    const a = el('a', 'tile'),
      tile = el('span', 'glyph');
    const host = new URL(url).hostname.replace(/^www\./, '');
    a.href = url;
    a.title = title + ' · ' + host;
    a.referrerPolicy = 'no-referrer';
    tile.setAttribute('aria-hidden', 'true');
    if (Object.hasOwn(icons, host) && !links.querySelector('[data-mark="' + host + '"]')) {
      tile.dataset.mark = host;
      tile.innerHTML = '<svg viewBox="0 0 24 24">' + icons[host] + '</svg>';
    } else tile.textContent = Array.from(title)[0]?.toUpperCase() || '•';
    a.append(tile, el('span', '', title));
    a.addEventListener('contextmenu', (event) => {
      event.preventDefault();
      edit(i);
    });
    links.append(a);
    const row = el('div', 'row'),
      label = el('button', '', title),
      up = el('button', '', '↑'),
      change = el('button', '', 'Edit');
    label.onclick = change.onclick = () => edit(i);
    change.setAttribute('aria-label', 'Edit ' + title);
    up.disabled = i === 0;
    up.title = 'Move up';
    up.setAttribute('aria-label', 'Move ' + title + ' up');
    up.onclick = () => {
      if (i > 0) {
        state.links.splice(i - 1, 0, state.links.splice(i, 1)[0]);
        save();
      }
    };
    row.append(label, up, change);
    rows.append(row);
  });
  byId('more').hidden = state.links.length >= 10;
  if (state.links.length < 10) {
    const add = el('button', 'tile add'),
      glyph = el('span', 'glyph');
    glyph.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M12 5v14"/></svg>';
    add.append(glyph, el('span', '', 'Add'));
    add.title = 'Add shortcut';
    add.onclick = () => edit();
    links.append(add);
  }
}
byId('search').onsubmit = (event) => {
  event.preventDefault();
  const q = byId('q');
  const dest = destination(q.value);
  if (!dest && q.value.trim()) {
    if (walletInput(q.value)) {
      q.value = '';
      q.setCustomValidity('Wallet details cleared. Open your wallet to review payments.');
      q.reportValidity();
      return;
    }
    q.setCustomValidity(
      onionInput(q.value)
        ? 'Use Tor Browser for .onion sites. In FoxEdge, press Ctrl+Shift+P.'
        : 'Check the address and remove any sign-in details.',
    );
    q.reportValidity();
    return;
  }
  if (dest) location.assign(dest);
  else byId('q').focus();
};
byId('q').oninput = (e) => e.target.setCustomValidity('');
byId('q').onkeydown = (e) => {
  if (e.key === 'Escape') {
    e.target.value = '';
    e.target.setCustomValidity('');
  }
};
byId('tune').onclick = () => settings.showModal();
byId('more').onclick = () => edit();
for (const input of ['glow', 'font', 'show', 'intro'])
  byId(input).onchange = (e) => {
    state[input] = input === 'font' ? e.target.value : e.target.checked;
    save();
  };
for (const dialog of [settings, editor]) {
  dialog.querySelector('.close').onclick = () => dialog.close();
  dialog.onclick = (e) => {
    if (e.target === dialog) {
      const r = dialog.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)
        dialog.close();
    }
  };
}
byId('url').oninput = () => byId('url').setCustomValidity('');
byId('edit').onsubmit = (event) => {
  event.preventDefault();
  const title = byId('name').value.trim(),
    url = webAddress(byId('url').value);
  if (!title) {
    byId('name').focus();
    return;
  }
  if (!url) {
    byId('url').setCustomValidity('Enter a web address such as example.com.');
    byId('url').reportValidity();
    return;
  }
  if (index < 0 && state.links.length < 10) state.links.push({ title, url });
  else if (index >= 0) state.links[index] = { title, url };
  editor.close();
  save();
};
byId('remove').onclick = () => {
  if (index >= 0) {
    state.links.splice(index, 1);
    editor.close();
    save();
  }
};
window.addEventListener('storage', (e) => {
  if (e.key === storeKey) {
    if (editor.open) editor.close();
    state = load();
    render();
  }
});
render();
