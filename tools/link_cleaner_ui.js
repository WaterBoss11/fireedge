/* [NEW DRAFT] UI for link_cleaner.js. No network, no storage. All text is inserted with textContent. */
(function () {
  'use strict';
  const C = globalThis.LinkCleaner;
  const $ = (id) => document.getElementById(id);
  function note(kind, text) {
    const li = document.createElement('li');
    li.className = kind;
    li.textContent = text;
    $('notes').append(li);
  }
  function run() {
    $('notes').replaceChildren();
    const lines = $('input').value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 200);
    const out = [];
    for (const line of lines) {
      const r = C.clean(line);
      if (!r.ok) { out.push(line); note('bad', 'Not cleaned (' + r.error + '): ' + line.slice(0, 80)); continue; }
      out.push(r.output);
      if (r.removed.length || r.pathRemoved.length) note('', 'Removed ' + r.removed.map((x) => x.name).concat(r.pathRemoved).join(', ') + ' from ' + r.output.slice(0, 60));
      for (const u of r.unwrapped) note('', 'Unwrapped a redirect via ' + u.via);
      for (const w of r.warnings) note('warn', w.message);
    }
    if (lines.length && !$('notes').children.length) note('', 'No known tracking parameters found.');
    $('output').value = out.join('\n');
    $('copy').hidden = !out.length;
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText($('output').value);
      note('', 'Copied.');
    } catch (error) {
      $('output').select();
      note('warn', 'Copy was blocked here: the text is selected, press Ctrl/Cmd+C.');
    }
  }
  $('clean').addEventListener('click', run);
  $('copy').addEventListener('click', copy);
  $('input').addEventListener('input', run);
})();
