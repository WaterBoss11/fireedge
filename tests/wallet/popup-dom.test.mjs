// [NEW DRAFT] Regression tests for the staged popup against a minimal DOM stub. No browser, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const elements = new Map();
const listeners = {};
const element = id => ({
  id, value: id === 'chain' || id === 'payChain' ? 'XMR' : '', hidden: false, disabled: false, checked: false,
  textContent: '', width: 300, height: 300, selectedOptions: [{textContent: 'Monero'}],
  focus() {}, select() {}, scrollIntoView() {}, addEventListener() {},
  setAttribute(k, v) { this['@' + k] = v; }, getAttribute(k) { return this['@' + k] ?? null; },
  getContext: () => ({fillRect() {}, fillStyle: ''})
});
globalThis.document = {
  hidden: false, execCommand: () => true,
  getElementById: id => { if (!elements.has(id)) elements.set(id, element(id)); return elements.get(id); },
  addEventListener() {}
};
globalThis.window = {
  addEventListener: (type, fn) => { (listeners[type] ??= []).push(fn); },
  dispatchEvent(event) { for (const fn of listeners[event.type] ?? []) fn(event); return true; }
};
await import('../../dist/wallet/popup.js');
const el = id => document.getElementById(id);
const XMR = '4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge';

test('[REFACTOR] F-1: toggling "verified" never extends the 120 s exposure window', t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  el('chain').value = 'XMR';
  el('publicAddress').value = XMR;
  el('walletCheck').onclick();
  assert.equal(el('walletResult').hidden, false);
  const compared = el('compared');
  const toggle = checked => { compared.checked = checked; compared.onchange({target: compared}); };
  toggle(true);
  assert.equal(el('walletCode').hidden, false);
  assert.ok(el('walletCode').width > 0);
  for (let i = 0; i < 5; i++) {
    t.mock.timers.tick(20000);          // 100 s elapsed after the loop
    toggle(false);
    toggle(true);
  }
  t.mock.timers.tick(19999);            // 119.999 s since Check
  assert.equal(el('walletCode').hidden, false);
  assert.equal(el('walletText').value, XMR);
  t.mock.timers.tick(1);                // 120 s
  assert.equal(el('walletCode').hidden, true);
  assert.equal(el('walletCode').width, 0);
  assert.equal(el('walletResult').hidden, true);
  assert.equal(el('walletText').value, '');
  assert.equal(el('publicAddress').value, '');
  assert.equal(compared.checked, false);
  assert.equal(el('walletCopy').disabled, true);
});

test('[REFACTOR] F-2: drag-drop is blocked on every address and amount field', () => {
  for (const id of ['publicAddress', 'recipient', 'amount', 'payAddress', 'payAmount']) {
    let prevented = false;
    assert.equal(typeof el(id).ondrop, 'function', id);
    el(id).ondrop({preventDefault() { prevented = true; }});
    assert.equal(prevented, true, id);
  }
});

test('[REFACTOR] F-3: the readonly address mirror opts out of autofill and form history', () => {
  const html = readFileSync(new URL('../../dist/wallet/popup.html', import.meta.url), 'utf8');
  assert.match(html, /<textarea id="walletText"[^>]*\bautocomplete="off"/);
});
