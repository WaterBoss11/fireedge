/* [NEW DRAFT] UI for metadata_scrubber.js. No network, no storage. All text is inserted with textContent. */
(function () {
  'use strict';
  const S = globalThis.MetadataScrubber;
  const $ = (id) => document.getElementById(id);
  const MAX = 100 * 1024 * 1024;
  let urls = [];
  const fmt = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
  function reset() {
    for (const u of urls) URL.revokeObjectURL(u);
    urls = [];
    $('result').hidden = true;
    $('error').hidden = true;
    $('preview').removeAttribute('src');
    $('download').removeAttribute('href');
    $('removed').tBodies[0].replaceChildren();
  }
  function fail(message) {
    reset();
    $('error').textContent = message;
    $('error').hidden = false;
  }
  function cell(row, text) {
    const td = document.createElement('td');
    td.textContent = text;
    row.append(td);
  }
  async function handle(file) {
    reset();
    if (!file) return;
    if (file.size > MAX) return fail('That file is larger than 100 MB.');
    let result;
    try {
      result = S.scrub(new Uint8Array(await file.arrayBuffer()), { keepIcc: $('icc').checked });
    } catch (error) {
      return fail('Not cleaned: ' + error.message);
    }
    const type = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' }[result.format];
    const url = URL.createObjectURL(new Blob([result.output], { type }));
    urls.push(url);
    const removedBytes = result.removed.reduce((n, r) => n + r.bytes, 0) + result.trailing;
    $('summary').textContent = result.removed.length || result.trailing
      ? `Removed ${result.removed.length} metadata item(s)` + (result.trailing ? ` and ${fmt(result.trailing)} of trailing data` : '') + ` (${fmt(removedBytes)}).`
      : 'No metadata found. The file is unchanged.';
    $('verified').textContent = `Checked: the cleaned ${result.format.toUpperCase()} was re-read and contains no metadata segments. ${fmt(result.inputBytes)} \u2192 ${fmt(result.outputBytes)}.`;
    const body = $('removed').tBodies[0];
    for (const item of result.removed) {
      const row = document.createElement('tr');
      cell(row, item.name);
      cell(row, String(item.bytes));
      cell(row, item.hints.length ? item.hints.join(', ') : '\u2014');
      body.append(row);
    }
    $('removed').hidden = result.removed.length === 0;
    $('kept').textContent = 'Kept: ' + (result.kept.join(', ') || 'image data only') + '.';
    $('download').href = url;
    $('download').setAttribute('download', file.name.replace(/\.[^.]*$/, '') + '-clean.' + (result.format === 'jpeg' ? 'jpg' : result.format));
    $('preview').src = url;
    $('result').hidden = false;
  }
  const drop = $('drop');
  $('file').addEventListener('change', (e) => { handle(e.target.files[0]); e.target.value = ''; });
  $('icc').addEventListener('change', () => {});
  for (const type of ['dragenter', 'dragover']) drop.addEventListener(type, (e) => { e.preventDefault(); drop.classList.add('over'); });
  for (const type of ['dragleave', 'drop']) drop.addEventListener(type, () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); handle(e.dataTransfer.files[0]); });
  drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file').click(); } });
  // A file dropped outside the zone must not navigate the tab to the image.
  for (const type of ['dragover', 'drop']) window.addEventListener(type, (e) => e.preventDefault());
})();
