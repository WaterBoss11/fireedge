/* [NEW DRAFT] FoxEdge OPSEC toolbar action. One fixed message to the local native host; nothing else, no network. */
'use strict';
const HOST = 'foxedge_opsec';
browser.action.onClicked.addListener(async () => {
  try {
    const reply = await browser.runtime.sendNativeMessage(HOST, { cmd: 'launch' });
    const ok = !!reply && reply.ok === true;
    await browser.action.setBadgeText({ text: ok ? 'ON' : '!' });
    await browser.action.setBadgeBackgroundColor({ color: ok ? '#d1001f' : '#6b6b6b' });
    await browser.action.setTitle({ title: ok ? 'OPSEC window opened (separate, ephemeral)' : 'OPSEC: ' + String((reply && reply.error) || 'failed') });
  } catch (error) {
    await browser.action.setBadgeText({ text: '!' });
    await browser.action.setTitle({ title: 'OPSEC: native host not installed (see gecko/README.md)' });
  }
});
