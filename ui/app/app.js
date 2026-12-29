'use strict';
// FoxEdge UI. No framework, no markup built from data (text nodes only), no external requests. The token never leaves memory.
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const q = new URLSearchParams(location.search);
  if (q.has('noanim')) document.documentElement.setAttribute('data-noanim', '');
  let token = (location.hash.match(/[#&]t=([A-Za-z0-9_-]{20,})/) || [])[1] || null;
  if (location.hash) history.replaceState(null, '', location.pathname + location.search);   // the fragment is not kept in the address bar or history

  const h = (tag, attrs = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === false || v == null) continue;
      if (k === 'class') el.className = v; else if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return el;
  };
  const icon = (id, cls = '') => { const s = document.createElementNS(NS, 'svg'); s.setAttribute('class', 'ico ' + cls); s.setAttribute('aria-hidden', 'true'); const u = document.createElementNS(NS, 'use'); u.setAttribute('href', '#' + id); s.append(u); return s; };
  const TONE_ICON = { green: 'i-check', amber: 'i-dash', red: 'i-x', slate: 'i-circle' };
  const pill = (tone, text, title) => h('span', { class: 'pill ' + tone, title }, icon(TONE_ICON[tone] || 'i-circle'), text);
  const say = (t) => { document.getElementById('live').textContent = t; };

  function wipeCard(d) {
    const input = h('input', { type: 'text', id: 'wipe-confirm', autocomplete: 'off', 'aria-label': 'Type WIPE to confirm', placeholder: 'WIPE' });
    const out = h('div', { id: 'wipe-report', role: 'status' });
    const btn = h('button', { class: 'btn danger', id: 'wipe-button', type: 'button', disabled: true }, 'Wipe All FoxEdge Data');
    input.addEventListener('input', () => { btn.disabled = input.value !== 'WIPE'; });
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const r = await api('/api/wipe-all', { confirm: input.value });
        token = null;                                               // the server rotated the token: this page cannot talk to it any more
        out.replaceChildren(h('p', {}, (r.ok ? 'Wiped. ' : 'PARTIAL wipe: some items could not be removed. ') + `${r.deleted.length} items removed, ${r.bytes_freed} bytes. Clipboard: ${r.clipboard}. `),
          h('p', { class: 'sub' }, 'Memory: ' + r.zeroization), ...(r.failed || []).map((f) => h('p', { class: 'note red' }, f.path + ': ' + f.reason)),
          h('p', { class: 'sub' }, 'This page is now disconnected (its token was rotated). Start the UI again to continue.'));
      } catch (e) { out.replaceChildren(h('p', { class: 'note red' }, 'Wipe failed: ' + e.message)); }
    });
    const warn = [];
    if (d.persistent_profiles) warn.push(h('p', { class: 'note amber' }, `${d.persistent_profiles} persistent profile(s) exist and will be deleted.`));
    warn.push(h('p', { class: 'note amber' }, 'An in-memory Wallet v2 vault, if one is open in a browser session, is lost when its session is stopped.'));
    return h('article', { class: 'card', 'aria-label': 'Wipe all' }, h('h2', {}, 'Wipe All FoxEdge Data'), ...warn,
      h('p', { class: 'sub' }, d.wipe_note), h('label', {}, 'Type WIPE to enable', input), btn, out);
  }

  async function api(path, body) {
    const opt = { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' };
    if (body !== undefined) { opt.method = 'POST'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    const r = await fetch(path, opt);
    const doc = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(doc.error || r.statusText), { remediation: doc.remediation, status: r.status });
    return doc;
  }

  let state = null, view = 'profiles', run = null;
  const VIEWS = [
    ['profiles', 'Profiles', 'i-user'], ['backends', 'Backends', 'i-layers'], ['privacy', 'Privacy & uBO', 'i-lock'],
    ['network', 'Network', 'i-globe'], ['diagnostics', 'Diagnostics & Wallet', 'i-pulse'],
  ];
  const nav = document.getElementById('nav'), main = document.getElementById('main');

  function renderNav() {
    nav.replaceChildren(...VIEWS.map(([id, label, ic]) => h('a', { href: '#' + id, 'aria-current': id === view ? 'page' : false, onclick: (e) => { e.preventDefault(); go(id); } }, icon(ic), label)));
  }
  function go(id) { view = id; renderNav(); render(); say(VIEWS.find((v) => v[0] === id)[1]); main.focus({ preventScroll: true }); }

  const heading = (title, lede) => [h('div', { class: 'page-head' }, h('h1', {}, title), h('p', { class: 'lede' }, lede))];

  // ---- views -------------------------------------------------------------------------------------------------------------------------
  function profilesView() {
    const wrap = h('div', {});
    wrap.append(...heading('Profiles', 'Each profile is an isolated, wiped-on-exit browser session. Metadata is stored in your app-data folder, never in the repository.'));
    if (run) wrap.append(launchPanel());
    const grid = h('div', { class: 'grid' });
    for (const p of state.profiles) {
      const busy = !!run && !run.done;
      grid.append(h('article', { class: 'card', 'aria-label': p.name },
        h('div', { class: 'card-head' }, icon('i-user', 'lg'), h('div', { class: 'grow' }, h('h2', {}, p.name), h('div', { class: 'sub mono' }, p.id))),
        h('div', { class: 'chips' }, p.badges.map((b) => pill(b.tone, b.text))),
        h('dl', { class: 'kv' }, h('dt', {}, 'Backend'), h('dd', {}, p.backend), h('dt', {}, 'Network'), h('dd', {}, p.network),
          h('dt', {}, 'Mode'), h('dd', {}, p.mode === 'ephemeral' ? 'Ephemeral (wiped)' : 'Persistent (opt-in)'), h('dt', {}, 'uBlock Origin'), h('dd', {}, p.ubo_enabled ? 'on' : 'off'),
          h('dt', {}, 'Time zone'), h('dd', {}, p.tz || (p.network === 'tor-arti' ? 'UTC (Tor, fixed)' : 'UTC (Atlantic/Reykjavik), none selected'))),
        p.tz_note ? h('p', { class: 'sub' }, p.tz_note) : null,
        h('div', { class: 'row' },
          h('button', { class: 'btn primary', type: 'button', disabled: busy || p.running, onclick: () => launch(p) }, icon('i-play'), 'Launch'),
          deleteButton(p, busy || p.running))));
    }
    wrap.append(grid, newProfileCard(), sweepCard());
    return wrap;
  }
  function deleteButton(p, disabled) {
    const b = h('button', { class: 'btn danger ghost', type: 'button', disabled, 'aria-label': 'Delete profile ' + p.name }, icon('i-trash'), 'Delete');
    b.addEventListener('click', () => {
      if (b.dataset.armed !== '1') { b.dataset.armed = '1'; b.replaceChildren(icon('i-trash'), 'Confirm delete'); setTimeout(() => { b.dataset.armed = ''; b.replaceChildren(icon('i-trash'), 'Delete'); }, 4000); return; }
      api('/api/profiles/delete', { id: p.id, confirm: true }).then(refresh).catch((e) => say('Delete failed: ' + e.message));
    });
    return b;
  }
  function newProfileCard() {
    const preset = h('select', { id: 'np-preset', 'aria-label': 'Preset' }, h('option', { value: 'disposable-browsing' }, 'Disposable Browsing'), h('option', { value: 'tor-ephemeral' }, 'Tor Ephemeral'), h('option', { value: 'wallet-vault' }, 'Wallet Vault'));
    const id = h('input', { id: 'np-id', placeholder: 'my-profile', pattern: '[a-z0-9][a-z0-9-]{0,39}', autocomplete: 'off', spellcheck: 'false' });
    const name = h('input', { id: 'np-name', placeholder: 'My profile', maxlength: '40', autocomplete: 'off' });
    const msg = h('div', { class: 'sub', role: 'status' });
    return h('section', { class: 'card', 'aria-label': 'New profile' }, h('h2', {}, 'New profile from a preset'),
      h('div', { class: 'row' }, h('label', {}, 'Preset', preset), h('label', {}, 'Id (a-z, 0-9, -)', id), h('label', {}, 'Name', name)),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', onclick: () => api('/api/profiles', { preset: preset.value, id: id.value, name: name.value }).then(refresh).catch((e) => { msg.textContent = e.message; }) }, 'Create'), msg));
  }
  function sweepCard() {
    const out = h('span', { class: 'sub', role: 'status' });
    return h('section', { class: 'card', 'aria-label': 'Sweep' }, h('h2', {}, 'Sweep dead profiles'),
      h('p', { class: 'sub' }, 'Removes leftovers from sessions that were killed. Running sessions, brand-new sessions and persistent profiles are never touched.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', onclick: () => api('/api/sweep', {}).then((r) => { out.textContent = `Removed ${r.removed}; kept ${r.skipped_live} running, ${r.skipped_persistent} persistent.`; }).catch((e) => { out.textContent = e.message; }) }, icon('i-sweep'), 'Sweep dead profiles'), out));
  }

  const CAP_ROWS = [['supports_full_mv2_ubo', 'Full MV2 uBlock Origin'], ['supports_strict_dns_pin', 'Strict DNS pinning'], ['supports_rfp', 'resistFingerprinting (RFP)'], ['supports_fpp', 'Fingerprinting Protection (FPP)'], ['supports_wallet_xpi', 'Wallet extension']];
  function backendsView() {
    const wrap = h('div', {}, ...heading('Backends', 'What each browser engine can really do. A missing capability is a hard refusal, never a silent fallback.'));
    const grid = h('div', { class: 'grid' });
    for (const b of state.backends) {
      grid.append(h('article', { class: 'card', 'aria-label': b.name },
        h('div', { class: 'card-head' }, icon('i-layers', 'lg'), h('div', { class: 'grow' }, h('h2', {}, b.name)), pill(b.production ? 'green' : 'amber', b.production ? 'PRODUCTION' : 'EXPERIMENTAL')),
        h('ul', { class: 'caps' }, CAP_ROWS.map(([k, label]) => h('li', {}, h('span', {}, label), pill(b[k] ? 'green' : 'slate', b[k] ? 'YES' : 'NO')))),
        h('dl', { class: 'kv' }, h('dt', {}, 'Ephemeral wipe'), h('dd', {}, b.ephemeral_wipe_grade), h('dt', {}, 'Telemetry'), h('dd', {}, b.telemetry_floor)),
        b.notes && b.notes.length ? h('ul', { class: 'sub notes' }, [].concat(b.notes).map((n) => h('li', {}, n))) : null));
    }
    wrap.append(grid, h('div', { class: 'note' }, 'Chrome and Edge are policy generators only, behind --experimental-backends. They cannot run full uBlock Origin (Manifest V2 is gone); uBlock Origin Lite is the only option there.'));
    return wrap;
  }
  function privacyView() {
    const u = state.privacy.ubo;
    const wrap = h('div', {}, ...heading('Privacy & uBO', 'Everything here is a fact about this build, not a setting that can be quietly flipped.'));
    wrap.append(h('div', { class: 'grid' },
      h('article', { class: 'card' }, h('div', { class: 'card-head' }, icon('i-shield', 'lg'), h('h2', { class: 'grow' }, 'uBlock Origin (pinned)'), pill('green', 'PINNED')),
        h('dl', { class: 'kv' }, h('dt', {}, 'Version'), h('dd', {}, u.version || 'unknown'), h('dt', {}, 'SHA-256'), h('dd', { class: 'mono' }, u.sha256 || 'n/a'), h('dt', {}, 'Updates'), h('dd', {}, u.auto_update)),
        h('p', { class: 'sub' }, 'Only with browsing profiles on a custom proxy or VPN. Never with Tor/Arti and never with the wallet.')),
      h('article', { class: 'card' }, h('h2', {}, 'Always off'), h('div', { class: 'chips' }, pill('green', 'TELEMETRY OFF'), pill('green', 'NO GEO-IP LOOKUP'), pill('green', 'NO EXTERNAL FONTS/SCRIPTS')),
        h('p', { class: 'sub' }, 'This page loads nothing from the network but this local server.')),
      h('article', { class: 'card wide' }, h('h2', {}, 'Remote Settings'), h('div', { class: 'note slate' }, state.privacy.remote_settings),
        h('p', { class: 'sub' }, 'With uBlock Origin auto-update off, filter lists go stale until the pin is bumped. That is a deliberate trade-off: a fresh list fetch would contact third-party hosts at start-up.'))));
    return wrap;
  }
  function networkView() {
    const n = state.network;
    const sel = h('select', { id: 'tz', 'aria-describedby': 'tz-help' }, h('option', { value: '' }, 'Not set'));
    for (const z of n.zones) sel.append(h('option', { value: z.zone, disabled: !z.enabled }, z.zone + (z.enabled ? '' : '  (disabled on Windows)')));
    const help = h('div', { id: 'tz-help', class: 'sub', role: 'status' }, 'Pick a zone for custom-proxy sessions. Tor/Arti always stays UTC.');
    sel.addEventListener('change', () => { const z = n.zones.find((x) => x.zone === sel.value); help.textContent = z && !z.enabled ? z.reason : 'Applied to the session only; Fingerprinting Protection replaces full resistFingerprinting for that session.'; });
    const wrap = h('div', {}, ...heading('Network', 'How a profile reaches the internet. Proxy logins are read from an environment variable and never shown or stored.'));
    wrap.append(h('div', { class: 'grid' },
      h('article', { class: 'card' }, h('h2', {}, 'Session time zone (custom proxy only)'), h('label', {}, 'Zone', sel), help,
        n.windows_note ? h('div', { class: 'note' }, n.windows_note) : null),
      h('article', { class: 'card' }, h('h2', {}, 'Modes'), h('dl', { class: 'kv' }, h('dt', {}, 'Tor / Arti'), h('dd', {}, 'RFP, UTC, no uBO'), h('dt', {}, 'Custom proxy'), h('dd', {}, 'FPP, optional time zone and uBO'), h('dt', {}, 'VPN'), h('dd', {}, 'requires an active tunnel')),
        h('div', { class: 'chips' }, pill('green', 'FAIL-CLOSED'), pill('green', 'NO DIRECT FALLBACK')))));
    return wrap;
  }
  function diagnosticsView() {
    const d = state.diagnostics, w = state.wallet;
    const wrap = h('div', {}, ...heading('Diagnostics & Wallet', 'Where things are and what the wallet can honestly do today.'));
    wrap.append(h('div', { class: 'grid' },
      h('article', { class: 'card' }, h('h2', {}, 'Environment'), h('dl', { class: 'kv' }, h('dt', {}, 'Firefox'), h('dd', {}, d.firefox || 'not set'), h('dt', {}, 'Data folder'), h('dd', { class: 'mono' }, d.data_dir), h('dt', {}, 'Leftover sessions'), h('dd', {}, String(d.sweepable))),
        d.firefox_ok ? pill('green', 'FIREFOX FOUND') : pill('red', 'FIREFOX NOT SET'), d.firefox_ok ? null : h('div', { class: 'note red' }, 'Start the UI with --firefox PATH to launch sessions.')),
      h('article', { class: 'card' }, h('div', { class: 'card-head' }, icon('i-lock', 'lg'), h('h2', { class: 'grow' }, 'Wallet v2 (architecture)')),
        h('div', { class: 'chips' }, w.badges.map((b) => pill('amber', b)), pill('red', 'MAINNET DISABLED')),
        h('p', { class: 'sub' }, 'No signing and no broadcasting exist in this build. Addresses and unsigned transactions are testnet-only previews.'))));
    if ((d.gpo_warnings || []).length) wrap.prepend(h('div', { class: 'note amber', role: 'status' }, ...d.gpo_warnings.map((m) => h('p', {}, m))));
    wrap.append(wipeCard(d));
    const t1 = h('div', { class: 'grid' }), t2 = h('div', { class: 'chips' });
    for (const c of w.chains) {
      if (c.tier === 1) t1.append(h('article', { class: 'card', 'aria-label': c.name }, h('div', { class: 'card-head' }, h('h2', { class: 'grow' }, c.name), pill('amber', c.status.replace('-', ' '))),
        h('div', { class: 'sub' }, c.networks.map((x) => x.label).join(', ')), h('div', { class: 'chips' }, pill(c.capabilities.sign ? 'amber' : 'slate', 'SIGN: OFF'), pill('slate', 'BROADCAST: OFF'))));
      else t2.append(pill('slate', c.name + ' · PLANNED'));
    }
    wrap.append(h('h2', {}, 'Tier 1 (testnet architecture)'), t1, h('h2', {}, 'Tier 2 (metadata only)'), t2);
    return wrap;
  }

  // ---- launch stepper (driven only by the launcher's own events) ---------------------------------------------------------------------
  const STEPS = [['validate', 'Validating profile & policy guard'], ['listener', 'Checking listener ownership & exclusive bind'], ['preflight', 'Running leak preflight'],
    ['bootstrap', 'Bootstrapping Tor/Arti circuit'], ['ubo', 'Staging pinned uBlock Origin'], ['launch', 'Launching isolated browser session']];
  const MARK = { pending: 'i-circle', start: 'i-spin', ok: 'i-check', fail: 'i-x', skipped: 'i-dash' };

  async function launch(profile) {
    run = { profile, steps: Object.fromEntries(STEPS.map(([k]) => [k, { state: 'pending', detail: '' }])), trace: [], t0: performance.now(), done: false, error: null, id: null, exit: null };
    render();
    try {
      const r = await api('/api/launch', { profile_id: profile.id });
      run.id = r.run; render();
      const resp = await fetch('/api/events/' + r.run, { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' });
      const reader = resp.body.getReader(), dec = new TextDecoder(); let buf = '';
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true });
        let i; while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (line) onEvent(line); }
      }
    } catch (e) {
      run.error = { error: e.message, remediation: e.remediation || 'Nothing was started.' };
    }
    run.done = true; run.elapsed = performance.now() - run.t0; render(); refresh(true);
  }
  function onEvent(line) {
    let e; try { e = JSON.parse(line); } catch { return; }
    run.trace.push(line);
    if (e.step === 'session' && e.state === 'exit') { run.exit = e.code; }
    else if (run.steps[e.step]) {
      run.steps[e.step] = { state: e.state, detail: e.detail || '' };
      if (e.state === 'fail') run.error = { error: e.error || e.detail, remediation: e.remediation, step: e.step };
    }
    render(); say(`${(STEPS.find((s) => s[0] === e.step) || [0, e.step])[1]}: ${e.state}`);
  }
  const fmt = (ms) => { const s = ms / 1000; return `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}.${Math.floor((s * 10) % 10)}`; };
  function launchPanel() {
    const p = run.profile, tor = p.backend === 'tor-arti', ubo = p.ubo_enabled;
    const timer = h('span', { class: 'timer', id: 'elapsed', 'aria-label': 'Elapsed time' }, fmt((run.done ? run.elapsed : performance.now() - run.t0)));
    const list = h('ol', { class: 'steps', 'aria-label': 'Launch steps' });
    for (const [key, label] of STEPS) {
      const s = run.steps[key];
      if ((key === 'bootstrap' && !tor && s.state === 'pending') || (key === 'ubo' && !ubo && s.state === 'pending')) continue;
      const text = key === 'ubo' && state.privacy.ubo.version ? `${label} ${state.privacy.ubo.version}` : label;
      list.append(h('li', { class: 'step', 'data-state': s.state }, h('span', { class: 'mark' }, icon(MARK[s.state])),
        h('div', {}, h('div', { class: 'label' }, text, ' ', h('span', { class: 'sr' }, '(' + s.state + ')')), s.detail ? h('div', { class: 'detail' }, s.detail) : null)));
    }
    const active = !run.done;
    const status = run.error ? pill('red', 'STOPPED') : run.done ? pill('slate', 'SESSION ENDED') : run.steps.launch.state === 'ok' ? pill('green', 'RUNNING') : pill('amber', 'STARTING');
    const card = h('section', { class: 'card launch', 'aria-label': 'Launch ' + p.name },
      h('div', { class: 'card-head' }, icon('i-play', 'lg'), h('div', { class: 'grow' }, h('h2', {}, 'Launching ' + p.name), timer), status),
      list);
    if (run.error) card.append(h('div', { class: 'note red', role: 'alert' }, h('strong', {}, 'Not started. '), run.error.error, h('p', { class: 'sub' }, 'What to do: ', run.error.remediation || 'Open the technical trace.')));
    card.append(h('details', { class: 'trace' }, h('summary', {}, `Technical trace (${run.trace.length} events)`), h('pre', {}, run.trace.join('\n') || 'No events yet.')));
    const row = h('div', { class: 'row' });
    if (active) row.append(h('button', { class: 'btn danger', type: 'button', onclick: () => run.id && api('/api/cancel', { run: run.id }).catch(() => {}) }, icon('i-x'), 'Cancel'));
    else row.append(h('button', { class: 'btn', type: 'button', onclick: () => { run = null; render(); } }, 'Dismiss'));
    card.append(row);
    return card;
  }
  setInterval(() => { const t = document.getElementById('elapsed'); if (t && run && !run.done) t.textContent = fmt(performance.now() - run.t0); }, 100);

  // ---- shell -------------------------------------------------------------------------------------------------------------------------
  function render() {
    if (!token) { main.replaceChildren(h('div', { class: 'card' }, h('h2', {}, 'Open the URL printed by the launcher'), h('p', { class: 'sub' }, 'This page needs the one-time token that python ui/server.py prints after the # sign. Reload from that URL.'))); return; }
    if (!state) { main.replaceChildren(h('div', { class: 'empty', role: 'status' }, 'Loading')); return; }
    const v = { profiles: profilesView, backends: backendsView, privacy: privacyView, network: networkView, diagnostics: diagnosticsView }[view]();
    const keep = document.activeElement && document.activeElement.id;
    main.replaceChildren(v);
    if (keep) document.getElementById(keep)?.focus({ preventScroll: true });
  }
  async function refresh(quiet) {
    try { state = await api('/api/state'); } catch (e) { main.replaceChildren(h('div', { class: 'note red', role: 'alert' }, 'Cannot reach the local server: ' + e.message)); return; }
    render();
  }
  const themeBtn = document.getElementById('theme'), themeLabel = document.getElementById('theme-label');
  const themes = ['auto', 'dark', 'light'];
  let theme = 'auto'; try { theme = localStorage.getItem('fe-theme') || 'auto'; } catch {}
  const applyTheme = () => { if (theme === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', theme); themeLabel.textContent = theme[0].toUpperCase() + theme.slice(1); };
  themeBtn.addEventListener('click', () => { theme = themes[(themes.indexOf(theme) + 1) % 3]; try { localStorage.setItem('fe-theme', theme); } catch {} applyTheme(); say('Theme ' + theme); });
  if (q.get('theme') && themes.includes(q.get('theme'))) theme = q.get('theme');
  applyTheme(); renderNav(); render(); if (token) refresh();
  window.__fe = { go };
})();
