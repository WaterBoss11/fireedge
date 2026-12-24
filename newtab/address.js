'use strict';
function onionInput(text) {
  return /(?:[.\u3002\uff0e\uff61]|%2e)onion(?![a-z0-9-])/i.test(text);
}
function webAddress(raw) {
  const str = raw.trim();
  if (!str || /[\u0000-\u001f\u007f\\]/.test(str)) return null;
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
  if (!text || onionInput(text)) return null;
  const url = !/\s/.test(text) && webAddress(text);
  if (url) return url;
  // Don't turn a rejected URL with login details into a search query.
  if (/^[a-z][\w+.-]*:\/\//i.test(text) || /^[^\s/]+:[^\s/]*@/.test(text)) return null;
  return 'https://www.google.com/search?q=' + encodeURIComponent(text);
}
