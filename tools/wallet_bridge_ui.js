/* [NEW DRAFT] UI for wallet_bridge.js. No network, no storage, no logging. All text is inserted with textContent.
 * Every field is screened on every keystroke and paste; a secret clears the field at once. */
(function () {
  'use strict';
  const W = globalThis.WalletBridge;
  const $ = (id) => document.getElementById(id);
  const FIELDS = ['address', 'amount', 'label', 'message'];
  const ALLOWED_SCHEME = /^(?:solana|bitcoin|ethereum|monero):[\x21-\x7e]+$/;
  let current = null;

  function alertSecret() {
    $('alert').textContent = W.WARNING;
    $('alert').hidden = false;
  }
  function clearResult() {
    current = null;
    $('result').hidden = true;
    $('open').hidden = true;
    $('open').removeAttribute('href');
    $('verified').checked = false;
    $('uri').value = '';
  }
  function status(kind, text) {
    $('status').className = 'note ' + kind;
    $('status').textContent = text;
  }
  function screenAll() {
    for (const id of FIELDS) {
      const el = $(id);
      if (el.value && W.screenSecret(el.value).secret) {
        el.value = '';                       // cleared before anything else can read, copy or submit it
        clearResult();
        alertSecret();
        status('bad', '');
        return true;
      }
    }
    return false;
  }
  function li(list, text) {
    const item = document.createElement('li');
    item.textContent = text;
    list.append(item);
  }
  function render(r) {
    $('chain').textContent = r.chainName + ' (' + r.ticker + ')';
    $('kind').textContent = 'Recognized as: ' + r.kind.replace(/-/g, ' ') + '. Format and checksum only: this page cannot know the address is yours.';
    const g = $('groups');
    g.replaceChildren();
    r.groups.forEach((part, i) => {
      const span = document.createElement('span');
      span.textContent = part;
      if (i === 0 || i === r.groups.length - 1) span.className = 'edge';
      g.append(span);
    });
    $('first').textContent = r.first;
    $('last').textContent = r.last;
    $('warnings').replaceChildren();
    r.warnings.forEach((w) => li($('warnings'), w));
    $('checklist').replaceChildren();
    r.checklist.forEach((s) => li($('checklist'), s));
    $('uri').value = r.uri;
    $('mode').textContent = r.mode;
    $('verified').checked = false;
    $('open').hidden = true;
    $('open').removeAttribute('href');
    $('result').hidden = false;
  }
  function run() {
    $('alert').hidden = true;
    if (screenAll()) return;
    const address = $('address').value;
    if (!address.trim()) { clearResult(); status('', ''); return; }
    const r = W.buildHandoff({ address, amount: $('amount').value, label: $('label').value, message: $('message').value, wallet: $('wallet').value });
    if (!r.ok) {
      clearResult();
      if (r.secret) { for (const id of FIELDS) $(id).value = ''; alertSecret(); status('', ''); return; }
      status('bad', r.error);
      return;
    }
    status('good', 'Valid ' + r.chainName + ' address.');
    current = r;
    render(r);
  }
  async function copy(text, what) {
    try {
      await navigator.clipboard.writeText(text);
      status('good', what + ' copied. Paste it into your wallet and compare it again there.');
    } catch (error) {
      status('bad', 'Copy was blocked here: select the text and press Ctrl/Cmd+C.');
    }
  }
  function toggleOpen() {
    const open = $('open');
    if (current && $('verified').checked && ALLOWED_SCHEME.test(current.uri)) {
      open.setAttribute('href', current.uri);
      open.hidden = false;
    } else {
      open.removeAttribute('href');
      open.hidden = true;
    }
  }
  $('form').addEventListener('submit', (event) => event.preventDefault());
  for (const id of FIELDS) $(id).addEventListener('input', run);
  for (const id of FIELDS) $(id).addEventListener('paste', () => setTimeout(run, 0));
  $('wallet').addEventListener('change', run);
  $('verified').addEventListener('change', toggleOpen);
  $('copy-address').addEventListener('click', () => current && copy(current.address, 'Address'));
  $('copy-uri').addEventListener('click', () => current && copy(current.uri, 'Link'));
})();
