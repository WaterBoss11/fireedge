'use strict';
function matchesPrivateInput(text, pattern) {
  // Check a separate copy before any text can be sent to the search provider.
  // Leave ordinary addresses and user queries unchanged.
  let probe = text;
  for (let layer = 0; layer < 3; layer++) {
    probe = probe.normalize('NFKC').replace(/[\p{Cf}\x00-\x1f\x7f]/gu, '');
    if (pattern.test(probe)) return true;
    if (!probe.includes('%')) break;
    probe = probe.replace(/(?:%[0-9a-f]{2})+/gi, (group) => {
      try {
        return decodeURIComponent(group);
      } catch {
        return group.replace(/%([0-7][0-9a-f])/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      }
    });
  }
  return false;
}
function onionInput(text) {
  return matchesPrivateInput(text, /[.\u3002]onion(?![a-z0-9-])/i);
}
function walletInput(text) {
  // Only inspect locally. Do not resolve, open, store or search payment requests.
  const scheme = /(?:^|[^a-z0-9])(?:monero(?:-wallet)?|bitcoin|ethereum|litecoin|dogecoin|lightning|wc)\s*:/i;
  const base58 = /(?:^|[^A-Za-z0-9])(?:[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?|[13LMDA9][1-9A-HJ-NP-Za-km-z]{25,34})(?![A-Za-z0-9])/;
  const other = /(?:^|[^a-z0-9])(?:bc1[ac-hj-np-z02-9]{11,87}|ltc1[ac-hj-np-z02-9]{11,86}|0x[0-9a-f]{40})(?![a-z0-9])/i;
  return matchesPrivateInput(text, scheme) || matchesPrivateInput(text, base58) ||
    matchesPrivateInput(text, other);
}
function webAddress(raw) {
  const str = raw.trim();
  if (!str || walletInput(str) || onionInput(str) || /[\u0000-\u001f\u007f\\]/.test(str)) return null;
  if (
    !/^https?:\/\//i.test(str) &&
    /^[a-z][\w+.-]*:/i.test(str) &&
    !/^[a-z0-9.-]+:\d+(?:[/?#]|$)/i.test(str)
  )
    return null;
  try {
    const url = new URL(/^https?:\/\//i.test(str) ? str : 'https://' + str);
    if (onionInput(url.hostname) || url.username || url.password || !['https:', 'http:'].includes(url.protocol)) return null;
    if (
      !url.hostname.includes('.') &&
      !url.hostname.includes(':') &&
      url.hostname !== 'localhost' &&
      !/^https?:\/\//i.test(str)
    )
      return null;
    return url.href;
  } catch {
    return null;
  }
}
function destination(input) {
  const text = input.trim();
  if (!text || walletInput(text) || onionInput(text)) return null;
  const url = !/\s/.test(text) && webAddress(text);
  if (url) return url;
  // Don't turn a rejected URL with login details into a search query.
  if (/^[a-z][\w+.-]*:\/\//i.test(text) || /^[^\s/]+:[^\s/]*@/.test(text)) return null;
  return 'https://www.google.com/search?q=' + encodeURIComponent(text);
}
