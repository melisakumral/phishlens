// phishlens dashboard: hash routing, live updates over SSE and the
// layer-by-layer x-ray of a message. Every value from a message is
// escaped before it reaches the page.
(() => {
  'use strict';

  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ESC[c]);
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const LEVELS = ['clean', 'low', 'suspicious', 'dangerous', 'critical'];
  const LAYERS = [['header', 'H', 'Header'], ['body', 'B', 'Body'], ['links', 'L', 'Links'], ['attachments', 'A', 'Attachments']];

  // ---------- token and theme ----------
  const params = new URLSearchParams(location.search);
  let token = params.get('token') || sessionStorage.getItem('pl-token') || '';
  if (params.get('token')) sessionStorage.setItem('pl-token', token);
  const theme = params.get('theme') || localStorage.getItem('pl-theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  $('#theme').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('pl-theme', next);
    route();
  });

  const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const lvColor = (level) => cssVar('--lv-' + (LEVELS.includes(level) ? level : 'low'));
  const levelOf = (score) => (score >= 80 ? 'critical' : score >= 60 ? 'dangerous' : score >= 35 ? 'suspicious' : score >= 15 ? 'low' : 'clean');
  const lvChip = (level) => `<span class="lv lv-${esc(level)}">${esc(level)}</span>`;

  async function api(path, opts = {}) {
    const res = await fetch(path, { ...opts, headers: { 'X-Phishlens-Token': token, ...(opts.headers || {}) } });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || res.statusText);
    return body;
  }

  let toastTimer;
  function toast(msg, isErr) {
    const t = $('#toast');
    t.textContent = msg;
    t.className = 'toast show' + (isErr ? ' err' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.className = 'toast'; }, 4200);
  }

  // ---------- small drawings ----------
  function spark(values, color) {
    if (!values.length) return '';
    const w = 110, h = 40, max = Math.max(100, ...values);
    const step = values.length > 1 ? w / (values.length - 1) : 0;
    const pts = values.map((v, i) => [i * step, h - 4 - (v / max) * (h - 8)]);
    const line = pts.map((p) => p.map((n) => n.toFixed(1)).join(',')).join(' ');
    const area = `0,${h} ${line} ${((values.length - 1) * step).toFixed(1)},${h}`;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" aria-hidden="true">
      <polygon points="${area}" fill="${color}" opacity=".12" stroke="none"/>
      <polyline points="${line}" stroke="${color}" stroke-width="1.8"/>
      ${pts.map((p) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="1.8" fill="${color}" stroke="none"/>`).join('')}
    </svg>`;
  }

  function bars(values, colors) {
    const w = 110, h = 40, max = Math.max(1, ...values), bw = w / values.length - 4;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" aria-hidden="true">${values.map((v, i) => {
      const bh = Math.max(2, (v / max) * (h - 4));
      return `<rect x="${(i * (bw + 4)).toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${colors[i]}" stroke="none" opacity=".85"/>`;
    }).join('')}</svg>`;
  }

  function donut(parts, size = 92) {
    const total = parts.reduce((a, p) => a + p.value, 0) || 1;
    const r = size / 2 - 8, c = 2 * Math.PI * r;
    let off = 0;
    const arcs = parts.filter((p) => p.value > 0).map((p) => {
      const len = (p.value / total) * c;
      const s = `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" stroke="${p.color}" stroke-width="11" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 ${size / 2} ${size / 2})"/>`;
      off += len;
      return s;
    }).join('');
    return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true"><circle cx="${size / 2}" cy="${size / 2}" r="${r}" stroke="${cssVar('--glass-2')}" stroke-width="11"/>${arcs}</svg>`;
  }

  function emptyState(title, text) {
    return `<div class="empty"><svg viewBox="0 0 150 110" aria-hidden="true">
      <rect x="20" y="22" width="110" height="72" rx="8" class="e-env"/>
      <path d="M20 28l55 38 55-38" class="e-env"/>
      <path d="M12 58h126" class="e-scan"/></svg>
      <b>${esc(title)}</b><span>${esc(text)}</span></div>`;
  }

  function fileIcon(ext, risky) {
    const col = risky ? cssVar('--crimson') : cssVar('--cyan');
    const label = esc((ext || 'bin').slice(0, 4).toUpperCase());
    return `<svg class="fileicon" viewBox="0 0 30 36" aria-hidden="true">
      <path d="M3 2h16l8 8v24H3z" stroke="${col}" fill="${col}" fill-opacity=".08"/>
      <path d="M19 2v8h8" stroke="${col}"/>
      <text x="15" y="27" text-anchor="middle" font-size="7" font-family="monospace" font-weight="700" fill="${col}" stroke="none">${label}</text></svg>`;
  }

  // Mark letters outside ASCII in a host so homoglyphs stand out.
  function glyphs(host) {
    return Array.from(String(host || '')).map((ch) => (ch.charCodeAt(0) > 127 ? `<mark class="glyph" title="U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}">${esc(ch)}</mark>` : esc(ch))).join('');
  }

  const fmtSize = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B');
  const fmtDate = (s) => {
    const d = new Date(s);
    if (isNaN(d) || d.getFullYear() < 1990) return '-';
    return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
  };

  // ---------- data ----------
  let overview = null;
  let version = -1;

  async function loadOverview(force) {
    if (!overview || force) overview = await api('/api/overview');
    version = overview.version;
    $('#nav-links').textContent = overview.stats.riskyLinks || '';
    $('#nav-att').textContent = overview.stats.riskyAttachments || '';
    return overview;
  }

  // ---------- overview ----------
  async function renderOverview(el) {
    const ov = await loadOverview();
    const s = ov.stats, msgs = ov.messages;
    if (!msgs.length) {
      el.innerHTML = `<div class="card">${emptyState('No messages yet', 'Point serve at a folder of .eml files or use "Analyze .eml" to inspect one in memory.')}</div>`;
      return;
    }
    const byDate = msgs.slice().sort((a, b) => new Date(a.date) - new Date(b.date));
    const high = (s.levels.dangerous || 0) + (s.levels.critical || 0);
    const lvColors = LEVELS.map(lvColor);
    const avgLevel = levelOf(s.avgScore);
    el.innerHTML = `
      <div class="grid g4">
        <div class="card kpi"><h3>Messages</h3><div class="val">${s.messages}</div>
          <div class="sub">${msgs.filter((m) => m.source === 'upload').length} uploaded, ${ov.history} in history</div>${spark(byDate.map((m) => m.score), cssVar('--cyan'))}</div>
        <div class="card kpi"><h3>Average risk</h3><div class="val" style="color:${lvColor(avgLevel)}">${s.avgScore}<small>/100</small></div>
          <div class="sub">highest ${s.maxScore}, ${esc(avgLevel)} on average</div>
          <div style="position:absolute;right:14px;bottom:10px">${donut([{ value: s.avgScore, color: lvColor(avgLevel) }, { value: 100 - s.avgScore, color: 'transparent' }], 52)}</div></div>
        <div class="card kpi ${high ? 'alert' : ''}"><h3>High risk</h3><div class="val">${high}<small>of ${s.messages}</small></div>
          <div class="sub">${s.levels.critical || 0} critical, ${s.levels.dangerous || 0} dangerous</div>${bars(LEVELS.map((l) => s.levels[l] || 0), lvColors)}</div>
        <div class="card kpi"><h3>Risky links</h3><div class="val">${s.riskyLinks}<small>of ${s.links}</small></div>
          <div class="sub">${s.riskyAttachments} of ${s.attachments} attachments flagged</div>${bars([s.links - s.riskyLinks, s.riskyLinks, s.attachments - s.riskyAttachments, s.riskyAttachments], [cssVar('--cyan-2'), cssVar('--crimson'), cssVar('--cyan-2'), cssVar('--crimson')])}</div>
      </div>
      <div class="section">
        <div class="card"><h3>Messages by risk <span class="muted small">click a row to x-ray it</span></h3>
          <table><thead><tr><th>Score</th><th>Level</th><th>Message</th><th>Layers</th><th>Top finding</th></tr></thead><tbody>
          ${msgs.map((m) => `<tr class="click" data-id="${esc(m.id)}">
            <td class="score" style="color:${lvColor(m.level)}">${m.score}</td>
            <td>${lvChip(m.level)}</td>
            <td><div class="subj ellipsis">${esc(m.subject || '(no subject)')}</div><div class="muted small ellipsis">${esc(m.fromName ? m.fromName + ' <' + m.from + '>' : m.from)} &middot; ${esc(m.lang)}${m.source === 'upload' ? ' &middot; upload' : ''}</div></td>
            <td><div class="layers-mini">${(m.layers || []).map((l) => `<i title="${esc(l.name)} ${l.score}" style="background:${l.findings ? lvColor(levelOf(l.score)) : ''}"></i>`).join('')}</div></td>
            <td class="small">${esc(m.top || '-')}</td></tr>`).join('')}
          </tbody></table>
          ${ov.errors.length ? `<p class="small" style="color:var(--crimson)">${ov.errors.map(esc).join('<br>')}</p>` : ''}
        </div>
      </div>
      <div class="grid g3 section">
          <div class="card"><h3>Level distribution</h3>
            <div class="stack">${LEVELS.map((l) => `<span title="${l}" style="width:${((s.levels[l] || 0) / s.messages) * 100}%;background:${lvColor(l)}"></span>`).join('')}</div>
            <div class="legend">${LEVELS.map((l) => `<span><i style="background:${lvColor(l)}"></i>${l} ${s.levels[l] || 0}</span>`).join('')}</div></div>
          <div class="card"><h3>Most frequent rules</h3>
            ${s.topRules.slice(0, 7).map((r) => `<div class="hbar"><span class="t">${esc(r.title)}<code>${esc(r.rule)}</code></span>
              <span class="b"><span class="${r.category === 'attachments' || r.category === 'links' ? 'hot' : ''}" style="width:${(r.count / s.messages) * 100}%"></span></span><span class="n">${r.count}</span></div>`).join('') || '<p class="muted">No rule fired.</p>'}</div>
          <div class="card"><h3>Language</h3>
            <div style="display:flex;align-items:center;gap:18px;margin-top:8px">
              ${donut([{ value: s.langs.tr || 0, color: cssVar('--crimson') }, { value: s.langs.en || 0, color: cssVar('--cyan') }, { value: (s.langs.mixed || 0) + (s.langs.unknown || 0), color: cssVar('--violet') }])}
              <div class="legend" style="flex-direction:column;gap:6px">
                <span><i style="background:var(--crimson)"></i>Turkish ${s.langs.tr || 0}</span>
                <span><i style="background:var(--cyan)"></i>English ${s.langs.en || 0}</span>
                <span><i style="background:var(--violet)"></i>mixed or unknown ${(s.langs.mixed || 0) + (s.langs.unknown || 0)}</span>
              </div></div></div>
      </div>`;
    $$('tr.click', el).forEach((tr) => tr.addEventListener('click', () => { location.hash = '#/anatomy/' + tr.dataset.id; }));
  }

  // ---------- anatomy (the x-ray) ----------
  const FOLD = { 'ç': 'c', 'ğ': 'g', 'ı': 'i', 'ö': 'o', 'ş': 's', 'ü': 'u', 'â': 'a', 'î': 'i', 'û': 'u', 'Ç': 'c', 'Ğ': 'g', 'I': 'i', 'İ': 'i', 'Ö': 'o', 'Ş': 's', 'Ü': 'u' };
  function foldChar(ch) {
    if (FOLD[ch]) return FOLD[ch];
    if (/\s/.test(ch)) return ' ';
    const low = ch.toLowerCase();
    return low.length === 1 ? low : ch;
  }

  // Highlight phrase hits (matched on folded text) in the original text.
  function highlight(text, hits) {
    const chars = Array.from(text || '');
    const folded = chars.map(foldChar).join('');
    const marks = new Array(chars.length).fill(false);
    (hits || []).forEach((h) => {
      if (!h) return;
      let i = folded.indexOf(h);
      while (i >= 0) {
        for (let k = i; k < i + h.length && k < marks.length; k++) marks[k] = true;
        i = folded.indexOf(h, i + h.length);
      }
    });
    let out = '', open = false;
    chars.forEach((ch, i) => {
      if (marks[i] && !open) { out += '<mark>'; open = true; }
      if (!marks[i] && open) { out += '</mark>'; open = false; }
      out += esc(ch);
    });
    return out + (open ? '</mark>' : '');
  }

  function authChip(auth, method) {
    const r = (auth || []).find((a) => a.method === method);
    const v = r ? r.result : 'missing';
    const cls = v === 'pass' ? 'ok' : (v === 'fail' || v === 'permerror') ? 'bad' : 'warn';
    return `<span class="chip ${cls}" title="${esc(r ? r.detail : 'no result recorded')}">${method.toUpperCase()} ${esc(v)}</span>`;
  }

  function ring(score, level) {
    const r = 90, c = 2 * Math.PI * r, col = lvColor(level);
    let ticks = '';
    for (let i = 0; i < 60; i++) {
      const a = (i / 60) * 2 * Math.PI - Math.PI / 2, r1 = i % 5 === 0 ? 100 : 103;
      ticks += `<line x1="${(110 + r1 * Math.cos(a)).toFixed(1)}" y1="${(110 + r1 * Math.sin(a)).toFixed(1)}" x2="${(110 + 106 * Math.cos(a)).toFixed(1)}" y2="${(110 + 106 * Math.sin(a)).toFixed(1)}"/>`;
    }
    const start = reduced ? c * (1 - score / 100) : c;
    return `<svg class="ring" viewBox="0 0 220 220" role="img" aria-label="risk ${score} of 100">
      <g class="ticks">${ticks}</g>
      <circle class="track" cx="110" cy="110" r="${r}" stroke-width="14"/>
      <circle class="arc" cx="110" cy="110" r="${r}" stroke-width="14" stroke="${col}" style="color:${col}"
        stroke-dasharray="${c.toFixed(2)}" stroke-dashoffset="${start.toFixed(2)}" data-target="${(c * (1 - score / 100)).toFixed(2)}"
        transform="rotate(-90 110 110)"/>
      <text class="num" x="110" y="118" text-anchor="middle" data-score="${score}">${reduced ? score : 0}</text>
      <text class="of" x="110" y="140" text-anchor="middle">out of 100</text>
      <text class="lvl" x="110" y="66" text-anchor="middle" fill="${col}" style="fill:${col}">${esc(level)}</text>
    </svg>`;
  }

  function animateRing(el) {
    if (reduced) return;
    const arc = $('.arc', el), num = $('.num', el);
    if (!arc) return;
    requestAnimationFrame(() => requestAnimationFrame(() => { arc.style.strokeDashoffset = arc.dataset.target; }));
    const target = +num.dataset.score, t0 = performance.now();
    const tick = (t) => {
      const p = Math.min(1, (t - t0) / 1600), e = 1 - Math.pow(1 - p, 3);
      num.textContent = Math.round(target * e);
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  async function renderAnatomy(el, id) {
    let data;
    try {
      data = await api('/api/messages/' + encodeURIComponent(id || 'top'));
    } catch (err) {
      if (!id) {
        el.innerHTML = `<div class="card">${emptyState('Nothing to x-ray', 'Analyze an .eml file to see its layers here.')}</div>`;
        return;
      }
      data = await api('/api/messages/top');
    }
    const ov = { messages: data.messages };
    const r = data.report;
    const pick = r.id;
    const layer = Object.fromEntries((r.layers || []).map((l) => [l.name, l]));
    const by = (name) => r.findings.filter((f) => f.layer === name);
    const risky = (name) => layer[name] && layer[name].findings > 0 && layer[name].score >= 15;
    const has = (rule) => r.findings.some((f) => f.rule === rule);
    const hits = r.findings.filter((f) => f.category === 'content' && f.evidence).flatMap((f) => f.evidence);
    const head = (name, title) => `<span class="tag">${name[0].toUpperCase()}</span><h4>${title}<b>${layer[name] ? layer[name].score : 0}/100</b></h4>`;

    const hops = r.received || [];
    const route = hops.length ? `<div class="route">${hops.map((h, i) => `${i ? '<span class="arrow">&rarr;</span>' : ''}<span class="hop">${esc(h.from || h.rdns || '?')}<small>${esc(h.ip || 'no ip')}${h.delay ? ' &middot; ' + (h.delay[0] === '-' ? '' : '+') + esc(h.delay) : ''}</small></span>`).join('')}<span class="arrow">&rarr;</span><span class="hop">${esc(hops[hops.length - 1].by || 'inbox')}<small>final</small></span></div>` : '<p class="empty-layer">No Received headers.</p>';

    const linksHTML = r.links.length ? r.links.map((l) => `<div class="linkrow">
        <span class="shown">${esc(l.text || l.url)}</span><span class="arrow">&rarr;</span>
        <span class="real ${l.flags.length ? 'bad' : ''}">${l.host ? glyphs(l.unicode || l.host) : esc(l.url)}${l.flags.map((f) => `<br><span class="chip bad">${esc(f.rule)}</span>`).join('')}</span></div>`).join('')
      : '<p class="empty-layer">No links.</p>';

    const attHTML = r.attachments.length ? r.attachments.map((a) => `<div class="filerow">${fileIcon(a.ext, a.flags.length)}
        <div style="min-width:0"><div class="mono">${esc(a.display || a.filename)}</div>
        <div class="muted small">${esc(a.kind)} &middot; ${fmtSize(a.size)} &middot; ${esc(a.contentType)}</div>
        <div>${a.flags.map((f) => `<span class="chip bad">${esc(f.rule)}</span>`).join('')}</div></div></div>`).join('')
      : '<p class="empty-layer">No attachments.</p>';

    el.innerHTML = `
      <div class="picker">${ov.messages.map((m) => `<button class="pick ${m.id === pick ? 'on' : ''}" data-id="${esc(m.id)}" type="button">
        <b style="color:${lvColor(m.level)}">${m.score}</b><span>${esc(m.subject || m.name)}</span></button>`).join('')}</div>
      <div class="xray">
        <div class="film">
          <div class="film-head"><span>specimen ${esc(r.name)}</span><span>${fmtSize(r.size)} &middot; ${r.parts.length} mime parts</span></div>
          <div class="layer ${risky('header') ? 'risky' : ''}">${head('header', 'Header')}
            <dl class="kv">
              <dt>From</dt><dd class="${has('sender.lookalike_domain') || has('sender.display_name_spoof') ? 'hot' : ''}">${esc(r.from.name || '')} &lt;${glyphs(r.from.email)}&gt;</dd>
              ${r.replyTo && r.replyTo.length ? `<dt>Reply-To</dt><dd class="${has('sender.reply_to_mismatch') ? 'hot' : ''}">${esc(r.replyTo[0].email)}</dd>` : ''}
              ${r.returnPath ? `<dt>Return-Path</dt><dd class="${has('sender.return_path_mismatch') ? 'hot' : ''}">${glyphs(r.returnPath)}</dd>` : ''}
              <dt>Subject</dt><dd>${esc(r.subject)}</dd>
              <dt>Date</dt><dd>${esc(fmtDate(r.date))}</dd>
              <dt>Auth</dt><dd>${authChip(r.auth, 'spf')}${authChip(r.auth, 'dkim')}${authChip(r.auth, 'dmarc')}</dd>
            </dl>${route}</div>
          <div class="layer ${risky('body') ? 'risky' : ''}">${head('body', 'Body')}
            <div style="margin-bottom:8px"><span class="chip">${esc(r.content.lang)}</span><span class="chip">${r.content.words} words</span>
              ${(r.content.topics || []).map((t) => `<span class="chip warn">${esc(t)}</span>`).join('')}
              ${(r.content.pressure || []).map((t) => `<span class="chip bad">${esc(t)}</span>`).join('')}
              ${r.forms ? `<span class="chip bad">${r.forms} form</span>` : ''}</div>
            <div class="body-text">${r.preview ? highlight(r.preview, hits) : '<span class="empty-layer">Empty body.</span>'}</div></div>
          <div class="layer ${risky('links') ? 'risky' : ''}">${head('links', 'Links (' + r.links.length + ')')}${linksHTML}</div>
          <div class="layer ${risky('attachments') ? 'risky' : ''}">${head('attachments', 'Attachments (' + r.attachments.length + ')')}${attHTML}</div>
        </div>
        <div class="verdict">
          <div class="card"><h3>Risk <span class="muted small">${esc(data.source)}</span></h3><div class="ring-wrap">${ring(r.score, r.level)}</div>
            ${LAYERS.map(([n, , label]) => `<div class="gauge"><span>${label}</span><span class="b"><span style="width:${layer[n] ? layer[n].score : 0}%;background:${lvColor(levelOf(layer[n] ? layer[n].score : 0))}"></span></span><span class="n">${layer[n] ? layer[n].score : 0}</span></div>`).join('')}
          </div>
          <div class="card"><h3>Why</h3>
            <p class="because"><b>${r.score}/100 ${esc(r.level)}</b>${r.findings.length ? ', because:' : ': no rule fired.'}</p>
            ${r.findings.map((f) => `<div class="finding"><span class="w ${f.weight >= 25 ? '' : f.weight >= 12 ? 'mid' : 'lowv'}">+${f.weight}</span>
              <div><div class="t">${esc(f.title)} <code>${esc(f.rule)}</code></div><div class="r">${esc(f.reason)}</div></div></div>`).join('')}
          </div>
        </div>
      </div>`;
    $$('.pick', el).forEach((b) => b.addEventListener('click', () => { location.hash = '#/anatomy/' + b.dataset.id; }));
    animateRing(el);
  }

  // ---------- links ----------
  let riskyOnly = false;
  async function renderLinks(el) {
    const rows = await api('/api/links');
    const shown = riskyOnly ? rows.filter((r) => r.flags.length) : rows;
    const flagged = rows.filter((r) => r.flags.length).length;
    el.innerHTML = `
      <div class="grid g3">
        <div class="card kpi"><h3>Links seen</h3><div class="val">${rows.length}</div><div class="sub">anchors, forms, frames and bare URLs</div></div>
        <div class="card kpi ${flagged ? 'alert' : ''}"><h3>Flagged</h3><div class="val">${flagged}</div><div class="sub">at least one check fired</div></div>
        <div class="card kpi"><h3>Homoglyph or punycode</h3><div class="val">${rows.filter((r) => r.flags.some((f) => f.rule === 'link.mixed_script' || f.rule === 'link.punycode' || f.rule === 'link.lookalike')).length}</div><div class="sub">domains dressed as others</div></div>
      </div>
      <div class="card section"><h3>All links <span><button class="btn small ${riskyOnly ? 'on' : ''}" id="risky-only" type="button">${riskyOnly ? 'Showing flagged only' : 'Show flagged only'}</button></span></h3>
        ${shown.length ? `<table><thead><tr><th>Visible text</th><th>Really opens</th><th>Source</th><th>Why</th><th>Message</th></tr></thead><tbody>
        ${shown.map((l) => `<tr class="click" data-id="${esc(l.messageId)}">
          <td class="mono small" style="max-width:240px;overflow-wrap:anywhere">${esc(l.text || '-')}</td>
          <td class="mono small" style="max-width:320px;overflow-wrap:anywhere"><b>${l.host ? glyphs(l.unicode || l.host) : esc(l.scheme + ':')}</b><div class="muted">${esc(l.url)}</div></td>
          <td><span class="chip">${esc(l.source)}</span></td>
          <td class="small">${l.flags.length ? l.flags.map((f) => `<div><span class="chip bad">${esc(f.rule)}</span> ${esc(f.reason)}</div>`).join('') : '<span class="chip ok">no flag</span>'}</td>
          <td class="small ellipsis" style="max-width:200px"><b style="color:${lvColor(levelOf(l.messageScore))}">${l.messageScore}</b> ${esc(l.message)}</td></tr>`).join('')}
        </tbody></table>` : emptyState('No links', riskyOnly ? 'No link raised a flag.' : 'None of the messages contain links.')}
      </div>`;
    $('#risky-only', el).addEventListener('click', () => { riskyOnly = !riskyOnly; renderLinks(el); });
    $$('tr.click', el).forEach((tr) => tr.addEventListener('click', () => { location.hash = '#/anatomy/' + tr.dataset.id; }));
  }

  // ---------- attachments ----------
  async function renderAttachments(el) {
    const rows = await api('/api/attachments');
    if (!rows.length) {
      el.innerHTML = `<div class="card">${emptyState('No attachments', 'None of the analyzed messages carry files.')}</div>`;
      return;
    }
    const count = (rule) => rows.filter((a) => a.flags.some((f) => f.rule === rule)).length;
    el.innerHTML = `
      <div class="grid g4">
        <div class="card kpi"><h3>Files</h3><div class="val">${rows.length}</div><div class="sub">${fmtSize(rows.reduce((n, a) => n + a.size, 0))} decoded</div></div>
        <div class="card kpi ${count('att.macro_office') ? 'alert' : ''}"><h3>Macros</h3><div class="val">${count('att.macro_office')}</div><div class="sub">VBA storage or macro formats</div></div>
        <div class="card kpi ${count('att.double_extension') + count('att.rtlo') ? 'alert' : ''}"><h3>Disguised names</h3><div class="val">${count('att.double_extension') + count('att.rtlo')}</div><div class="sub">double extension or RTLO</div></div>
        <div class="card kpi"><h3>Encrypted archives</h3><div class="val">${count('att.encrypted_archive')}</div><div class="sub">filters cannot look inside</div></div>
      </div>
      <div class="files section">${rows.map((a) => `<div class="card file-card ${a.flags.length ? 'risky' : ''}">
        <div class="file-top">${fileIcon(a.ext, a.flags.length)}<div style="min-width:0"><div class="file-name">${esc(a.display || a.filename)}</div>
          ${a.display ? `<div class="small" style="color:var(--crimson)">real name: ${esc(a.filename)}</div>` : ''}
          <div class="muted small">${esc(a.kind)} &middot; ${fmtSize(a.size)}</div></div></div>
        <div class="small"><span class="chip">${esc(a.contentType)}</span>${a.ext ? `<span class="chip">.${esc(a.ext)}</span>` : ''}</div>
        ${a.flags.length ? a.flags.map((f) => `<div class="reason"><span class="chip bad">${esc(f.rule)}</span> ${esc(f.reason)}</div>`).join('') : '<div><span class="chip ok">no flag</span></div>'}
        ${a.entries && a.entries.length ? `<div class="small muted">archive: ${a.entries.map((e) => `<span class="chip">${esc(e)}</span>`).join('')}</div>` : ''}
        <div class="hash">sha256 ${esc(a.sha256)}</div>
        <a class="small" href="#/anatomy/${esc(a.messageId)}">${esc(a.message)}</a></div>`).join('')}</div>`;
  }

  // ---------- history ----------
  async function renderHistory(el) {
    const list = await api('/api/history');
    if (!list.length) {
      el.innerHTML = `<div class="card">${emptyState('No history yet', 'Verdicts appear here as messages are analyzed.')}</div>`;
      return;
    }
    const pts = list.slice().reverse();
    const W = 1000, H = 220, L = 34, B = 26, n = pts.length;
    const x = (i) => L + (n > 1 ? (i / (n - 1)) * (W - L - 12) : (W - L) / 2);
    const y = (s) => 10 + (1 - s / 100) * (H - B - 10);
    const bands = [[0, 15, 'clean'], [15, 35, 'low'], [35, 60, 'suspicious'], [60, 80, 'dangerous'], [80, 100, 'critical']]
      .map(([a, b, l]) => `<rect class="band" x="${L}" y="${y(b)}" width="${W - L - 12}" height="${y(a) - y(b)}" fill="${lvColor(l)}"/>`).join('');
    const grid = [0, 25, 50, 75, 100].map((s) => `<line class="grid-l" x1="${L}" x2="${W - 12}" y1="${y(s)}" y2="${y(s)}"/><text x="${L - 8}" y="${y(s) + 4}" text-anchor="end">${s}</text>`).join('');
    const path = pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.score).toFixed(1)}`).join(' ');
    el.innerHTML = `
      <div class="card"><h3>Scores over time <span class="muted small">${n} verdicts</span></h3>
        <svg class="timeline" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-label="score timeline">
          ${bands}${grid}<path class="path" d="${path}"/>
          ${pts.map((p, i) => `<circle class="pt" cx="${x(i).toFixed(1)}" cy="${y(p.score).toFixed(1)}" r="5" fill="${lvColor(p.level)}"><title>${esc(p.name)}: ${p.score}</title></circle>`).join('')}
          <text x="${L}" y="${H - 6}">${esc(fmtDate(pts[0].at))}</text><text x="${W - 12}" y="${H - 6}" text-anchor="end">${esc(fmtDate(pts[n - 1].at))}</text>
        </svg></div>
      <div class="card section"><h3>Verdicts</h3>
        <table><thead><tr><th>When</th><th>Source</th><th>Score</th><th>Level</th><th>Message</th><th>Top finding</th></tr></thead><tbody>
        ${list.map((e) => `<tr class="${e.id ? 'click' : ''}" data-id="${esc(e.id)}"><td class="small mono">${esc(fmtDate(e.at))}</td><td><span class="chip">${esc(e.source)}</span></td>
          <td class="score" style="color:${lvColor(e.level)}">${e.score}</td><td>${lvChip(e.level)}</td>
          <td><div class="subj ellipsis">${esc(e.subject || e.name)}</div><div class="muted small">${esc(e.name)} &middot; ${esc(e.from)}</div></td>
          <td class="small">${esc(e.top || '-')}</td></tr>`).join('')}
        </tbody></table></div>`;
    $$('tr.click', el).forEach((tr) => tr.addEventListener('click', () => { location.hash = '#/anatomy/' + tr.dataset.id; }));
  }

  // ---------- rules ----------
  let ruleTab = 'all';
  async function renderRules(el) {
    const d = await api('/api/rules');
    const checks = d.rules.filter((r) => r.kind === 'check');
    const tabs = ['all', 'sender', 'links', 'attachments', 'content', 'phrases'];
    const visible = ruleTab === 'all' ? checks : checks.filter((r) => r.category === ruleTab);
    const trCount = d.phrases.filter((p) => p.lang === 'tr').length, enCount = d.phrases.filter((p) => p.lang === 'en').length;
    const list = (title, items) => `<div class="card"><h3>${title} <span class="muted small">${items.length}</span></h3><div style="margin-top:8px">${items.length ? items.map((i) => `<span class="chip">${esc(i)}</span>`).join('') : '<span class="muted small">none configured</span>'}</div></div>`;
    el.innerHTML = `
      <div class="grid g4">
        <div class="card kpi"><h3>Checks</h3><div class="val">${checks.length}</div><div class="sub">${d.disabled.length} disabled</div></div>
        <div class="card kpi"><h3>Turkish groups</h3><div class="val" style="color:var(--crimson)">${trCount}</div><div class="sub">kargo, e-Devlet, banka, vergi, odul...</div></div>
        <div class="card kpi"><h3>English groups</h3><div class="val" style="color:var(--cyan)">${enCount}</div><div class="sub">delivery, tax, prize, BEC...</div></div>
        <div class="card kpi"><h3>Sources</h3><div class="val" style="font-size:18px;margin-top:14px">${d.sources.map(esc).join('<br>')}</div></div>
      </div>
      <div class="section"><div class="tabs">${tabs.map((t) => `<button class="btn small ${t === ruleTab ? 'on' : ''}" data-tab="${t}" type="button">${t}</button>`).join('')}</div>
      ${ruleTab === 'phrases' ? `<div class="phrases">${d.phrases.map((p) => `<div class="card"><h3><span>${esc(p.title)}</span><span class="lang lang-${esc(p.lang)}">${esc(p.lang.toUpperCase())}</span></h3>
          <div class="small" style="margin:8px 0"><code>${esc(p.id)}</code> &middot; ${esc(p.kind)}${p.topic ? ' &middot; ' + esc(p.topic) : ''} &middot; weight ${p.weight}</div>
          ${p.patterns.slice(0, 6).map((x) => `<code class="pattern">${esc(x)}</code>`).join('')}${p.patterns.length > 6 ? `<span class="muted small">and ${p.patterns.length - 6} more</span>` : ''}</div>`).join('')}</div>`
        : `<div class="card"><table><thead><tr><th>Rule</th><th>Category</th><th>Weight</th><th>What it means</th></tr></thead><tbody>
        ${visible.map((r) => `<tr style="${r.enabled ? '' : 'opacity:.45'}"><td class="mono small">${esc(r.id)}</td><td><span class="chip">${esc(r.category)}</span></td>
          <td class="mono" style="white-space:nowrap"><span class="wbar"><span style="width:${(r.weight / 50) * 100}%"></span></span>${r.weight}</td>
          <td><b>${esc(r.title)}</b>${r.enabled ? '' : ' <span class="chip warn">disabled</span>'}<div class="muted small">${esc(r.detail)}</div></td></tr>`).join('')}
        </tbody></table></div>`}
      </div>
      <div class="grid g3 section">${list('Protected domains', d.lists.protectedDomains)}${list('URL shorteners', d.lists.shorteners)}${list('Free-mail domains', d.lists.freeMail)}</div>`;
    $$('[data-tab]', el).forEach((b) => b.addEventListener('click', () => { ruleTab = b.dataset.tab; renderRules(el); }));
  }

  // ---------- about ----------
  function renderAbout(el) {
    el.innerHTML = `<div class="grid g-wide"><div class="card prose">
      <h3>What phishlens does</h3>
      <p>phishlens reads a suspicious e-mail as a file and never opens it the way a mail client would. It answers four questions:
      is the sender who it claims to be, does a link go somewhere other than it says, could an attachment run code, and is the
      text trying to scare or rush the reader. Every finding carries a reason, and the findings add up to a score from 0 to 100.</p>
      <div class="steps">
        <div class="step"><b>H / header</b>Received chain, SPF, DKIM and DMARC verdicts, Reply-To and Return-Path against From, look-alike sender domains.</div>
        <div class="step"><b>B / body</b>Urgency, threats, credential requests and executive fraud, plus Turkish and English pretexts: kargo, e-Devlet, banka, vergi iadesi, odul.</div>
        <div class="step"><b>L / links</b>Visible text against the real target, shorteners, raw IPs, punycode, Cyrillic or Greek letters inside Latin names.</div>
        <div class="step"><b>A / attachments</b>Double extensions, RTLO names, OLE and vbaProject.bin macros, encrypted archives, content that does not match the name.</div>
      </div>
      <h3>Scoring</h3>
      <p>Each rule has a weight from 1 to 95. A rule counts once per message, however many links or files raise it. Weights combine like independent probabilities, so the score rises with every finding but never passes 100:</p>
      <div class="formula">score = 100 &times; (1 &minus; &prod; (1 &minus; weight / 100))</div>
      <p>Levels: clean below 15, low from 15, suspicious from 35, dangerous from 60, critical from 80.</p>
      <h3>Extending the rules</h3>
      <p>Pass one or more JSON files with <code>-rules</code>. Known rule ids change weight or text, new phrase groups are added, lists are appended and <code>disable</code> switches checks off.</p>
      <pre>{
  "protectedDomains": ["bank.example.com"],
  "shorteners": ["kisa.example.net"],
  "rules": [{"id": "link.insecure", "weight": 8}],
  "disable": ["auth.dkim_none"],
  "phrases": [{"id": "local.invoice", "lang": "tr", "kind": "lure",
    "weight": 10, "title": "Fatura bahanesi",
    "patterns": ["odenmemis fatura", "fatura (ektedir|ekte)"]}]
}</pre>
      <p>Patterns are regular expressions over folded text: lower case with Turkish rules and without diacritics, so <code>sifrenizi</code> matches "Şifrenizi" and "ŞİFRENİZİ".</p>
    </div>
    <div class="grid" style="align-content:start">
      <div class="card"><h3>Safety</h3><p class="small">Fully offline: no DNS lookups, no link is followed, no attachment is opened or executed, nothing leaves the machine. Uploads are analyzed in memory. The dashboard listens on 127.0.0.1 and refuses other addresses without <code>-allow-remote</code>; every API call needs the access token.</p></div>
      <div class="card"><h3>Command line</h3><pre class="small" style="margin:8px 0 0;white-space:pre-wrap;font-family:var(--mono)">phishlens analyze mail.eml
phishlens batch ./inbox
phishlens rules
phishlens serve ./inbox</pre></div>
      <div class="card"><h3>Formats</h3><p class="small">analyze, batch and rules print table, json or markdown with <code>-format</code>.</p></div>
    </div></div>`;
  }

  // ---------- routing ----------
  const pages = { overview: renderOverview, anatomy: renderAnatomy, links: renderLinks, attachments: renderAttachments, history: renderHistory, rules: renderRules, about: renderAbout };
  let current = '';

  async function route() {
    const parts = (location.hash.replace(/^#\/?/, '') || 'overview').split('/');
    const name = pages[parts[0]] ? parts[0] : 'overview';
    const arg = parts[1] ? decodeURIComponent(parts[1]) : '';
    $$('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + name));
    $$('.nav a').forEach((a) => a.classList.toggle('active', a.dataset.page === name));
    const el = $('#page-' + name);
    $('#page-title').textContent = el.dataset.title;
    $('#page-sub').textContent = el.dataset.sub;
    document.title = el.dataset.title + ' - phishlens';
    current = name;
    if (!token) {
      el.innerHTML = `<div class="card">${emptyState('Access token needed', 'Open the address printed by "phishlens serve"; it carries ?token=...')}</div>`;
      return;
    }
    try {
      await pages[name](el, arg);
    } catch (err) {
      el.innerHTML = `<div class="card">${emptyState('Could not load this page', err.message)}</div>`;
    }
  }
  window.addEventListener('hashchange', route);

  // ---------- upload ----------
  $('#upload').addEventListener('change', async (ev) => {
    const f = ev.target.files[0];
    ev.target.value = '';
    if (!f) return;
    try {
      const buf = await f.arrayBuffer();
      const res = await api('/api/analyze?name=' + encodeURIComponent(f.name), { method: 'POST', body: buf, headers: { 'Content-Type': 'message/rfc822' } });
      overview = null;
      toast(`${f.name}: ${res.report.score}/100 ${res.report.level}`);
      location.hash = '#/anatomy/' + res.report.id;
    } catch (err) {
      toast(`${f.name}: ${err.message}`, true);
    }
  });

  // ---------- live updates ----------
  function connect() {
    if (!token || !window.EventSource) return;
    const live = $('#live');
    const es = new EventSource('/api/events?token=' + encodeURIComponent(token));
    es.addEventListener('state', async (ev) => {
      live.className = 'live ok';
      live.lastElementChild.textContent = 'live';
      const v = JSON.parse(ev.data).version;
      if (v !== version && version !== -1) {
        overview = null;
        await loadOverview(true).catch(() => {});
        if (current !== 'about') route();
      }
    });
    es.onerror = () => { live.className = 'live'; live.lastElementChild.textContent = 'reconnecting'; };
  }

  route();
  connect();
})();
