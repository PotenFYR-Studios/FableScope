/* Component kit: cards, fields, tables, result panels, toasts, drawer, palette. */

import { el, icon, clear, fmtInt, shortId, timeAgo, preview, copyText, download, isPlainObject, titleCase, statusTone, severityOf } from './dom.js';

/* ── toasts ──────────────────────────────────────────────────────────── */
export function toast({ type = 'info', title, msg, timeout = 4200 } = {}) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const ico = type === 'ok' ? 'check' : type === 'err' ? 'alert' : 'sparkles';
  const node = el('div.toast', { class: type },
    el('span.toast-ico', {}, icon(ico)),
    el('div.toast-body', {}, el('div.toast-title', { text: title || (type === 'err' ? 'Command failed' : 'Done') }), msg ? el('div.toast-msg', { text: msg }) : null),
    el('button.ghost-ico', { type: 'button', 'aria-label': 'Dismiss', onclick: () => close() }, icon('x')),
  );
  let timer;
  const close = () => {
    clearTimeout(timer);
    node.classList.add('out');
    setTimeout(() => node.remove(), 240);
  };
  host.appendChild(node);
  timer = setTimeout(close, timeout);
  return close;
}

/* ── primitives ──────────────────────────────────────────────────────── */
export const badge = (text, tone = '') => el('span.badge', { class: tone }, text);
export const sevBadge = (value) => el('span.sev', { class: severityOf({ severity: value }) }, String(value ?? 'info'));
export const statusBadge = (value) => badge(titleCase(value ?? 'unknown'), statusTone(value));

export function meter(percent, tone = '') {
  const pct = Math.max(0, Math.min(100, Number(percent) || 0));
  return el('div.meter', { class: tone }, el('i', { style: { width: `${pct}%` } }));
}

export function ring(percent, label) {
  const pct = Math.max(0, Math.min(100, Number(percent) || 0));
  const r = 38; const c = 2 * Math.PI * r;
  const svg = el('div.ring', {},
    el('div', { html: `<svg width="92" height="92" viewBox="0 0 92 92" aria-hidden="true">
      <defs><linearGradient id="ringGrad" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#7c5cff"/><stop offset="100%" stop-color="#22d3ee"/></linearGradient></defs>
      <circle class="ring-c" cx="46" cy="46" r="${r}"/>
      <circle class="ring-v" cx="46" cy="46" r="${r}" stroke-dasharray="${c}" stroke-dashoffset="${c - (c * pct) / 100}"/>
    </svg>` }),
    el('div.ring-label', { text: label ?? `${Math.round(pct)}%` }),
  );
  return svg;
}

export function statCard({ label, value, icon: ico, foot, glow, animate = false }) {
  const valueNode = el('div.stat-value', { text: animate ? '0' : fmtInt(value) });
  const card = el('div.stat', { style: glow ? { '--stat-glow': glow } : {} },
    el('div.stat-top', {}, el('span.stat-ico', {}, icon(ico)), el('span.stat-label', { text: label })),
    valueNode,
    foot ? el('div.stat-foot', { text: foot }) : null,
  );
  if (animate && typeof value === 'number') animaCount(valueNode, value);
  return card;
}

export function animaCount(node, target) {
  if (!Number.isFinite(target)) { node.textContent = fmtInt(target); return; }
  const start = performance.now();
  const dur = 520;
  const step = (t) => {
    const p = Math.min(1, (t - start) / dur);
    const eased = 1 - (1 - p) ** 3;
    node.textContent = fmtInt(Math.round(target * eased));
    if (p < 1) requestAnimationFrame(step);
  };
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) { node.textContent = fmtInt(target); return; }
  requestAnimationFrame(step);
}

export function meteors(host, count = 12) {
  const wrap = el('div.meteors');
  for (let i = 0; i < count; i += 1) {
    const left = Math.round(Math.random() * 100);
    const delay = (Math.random() * 6).toFixed(2);
    const duration = (3.6 + Math.random() * 3).toFixed(2);
    wrap.appendChild(el('span.meteor', { style: { left: `${left}%`, top: `${-10 + Math.random() * 30}%`, animationDelay: `${delay}s`, animationDuration: `${duration}s` } }));
  }
  host.appendChild(wrap);
  return wrap;
}

/* ── layout helpers ──────────────────────────────────────────────────── */
export function pageHeader({ eyebrow, title, sub, actions }) {
  return el('div.page-head',
    el('div.page-head-text',
      eyebrow ? el('span.eyebrow', {}, icon('sparkles'), eyebrow) : null,
      el('h1.page-title', { text: title }),
      sub ? el('p.page-sub', { text: sub }) : null,
    ),
    actions ? el('div.page-actions', {}, actions) : null,
  );
}

export function card({ title, desc, icon: ico, body, foot, actions, span = 'col-6', id, beam = false, spot = true, class: extra = '' }) {
  const node = el('section.card', { id, class: [span, spot ? 'spot' : '', beam ? 'beam' : '', extra].filter(Boolean).join(' ') },
    (title || actions) ? el('div.card-head',
      ico ? el('span.ch-ico', {}, icon(ico, 'ch')) : null,
      el('div', { style: { minWidth: 0 } },
        title ? el('div.card-title', { text: title }) : null,
        desc ? el('div.card-desc', { text: desc }) : null,
      ),
      actions ? el('div.btn-row', {}, actions) : null,
    ) : null,
    body,
    foot ? el('div.card-foot', {}, foot) : null,
  );
  if (spot) spotlight(node);
  return node;
}

export function spotlight(node) {
  node.addEventListener('pointermove', (e) => {
    const rect = node.getBoundingClientRect();
    node.style.setProperty('--mx', `${e.clientX - rect.left}px`);
    node.style.setProperty('--my', `${e.clientY - rect.top}px`);
  });
  return node;
}

export const grid2 = (...kids) => el('div.grid-2', {}, ...kids);
export const grid3 = (...kids) => el('div.grid-3', {}, ...kids);
export const row = (...kids) => el('div.row.wrap', {}, ...kids);
export const stack = (...kids) => el('div.stack', {}, ...kids);
export const divider = () => el('hr.hr');

export function empty({ icon: ico = 'layers', title = 'Nothing here yet', desc, action } = {}) {
  return el('div.empty',
    el('div.empty-ico', {}, icon(ico)),
    el('h4', { text: title }),
    desc ? el('p', { text: desc }) : null,
    action || null,
  );
}

export function skeletonRows(n = 4) {
  const wrap = el('div.stack', { style: { padding: '13px' } });
  for (let i = 0; i < n; i += 1) {
    wrap.appendChild(el('div.skel', { style: { width: `${92 - i * 11}%`, height: '13px' } }));
  }
  return wrap;
}

/* ── form controls ───────────────────────────────────────────────────── */
export function fieldWrap(label, control, hint, extra) {
  return el('label.field',
    label ? el('span.field-label', {}, label, extra || null) : null,
    control,
    hint ? el('span.field-hint', { text: hint }) : null,
  );
}

export function textField({ label, value = '', placeholder = '', hint, type = 'text', mono = false, id, required = false, min, step } = {}) {
  const input = el('input.input', { type, placeholder, value, id, class: mono ? 'mono' : '', autocomplete: 'off', spellcheck: 'false' });
  if (min !== undefined) input.min = min;
  if (step !== undefined) input.step = step;
  const wrap = fieldWrap(label, input, hint, required ? el('span.req', { text: '*' }) : null);
  wrap.input = input;
  Object.defineProperty(wrap, 'value', {
    get: () => input.value.trim(),
    set: (v) => { input.value = v ?? ''; },
  });
  return wrap;
}

export function areaField({ label, value = '', placeholder = '', hint, rows = 5, id } = {}) {
  const area = el('textarea.textarea', { placeholder, rows, id, spellcheck: 'false' });
  area.value = value;
  const wrap = fieldWrap(label, area, hint);
  wrap.input = area;
  Object.defineProperty(wrap, 'value', { get: () => area.value, set: (v) => { area.value = v ?? ''; } });
  return wrap;
}

export function selectField({ label, options = [], value, hint, id } = {}) {
  const select = el('select.select', { id });
  for (const opt of options) {
    const [optValue, optLabel] = Array.isArray(opt) ? opt : [opt, titleCase(opt)];
    select.appendChild(el('option', { value: optValue, text: optLabel }));
  }
  if (value !== undefined) select.value = value;
  const wrap = fieldWrap(label, select, hint);
  wrap.input = select;
  Object.defineProperty(wrap, 'value', { get: () => select.value, set: (v) => { select.value = v; } });
  return wrap;
}

export function checkField({ label, checked = false, hint } = {}) {
  const input = el('input', { type: 'checkbox' });
  input.checked = checked;
  const wrap = el('label.checkline', {}, input, el('span', { text: label }));
  wrap.input = input;
  Object.defineProperty(wrap, 'value', { get: () => input.checked, set: (v) => { input.checked = Boolean(v); } });
  if (hint) return el('div.field', {}, wrap, el('span.field-hint', { text: hint }));
  return wrap;
}

export function segmented(options, current, onPick) {
  const wrap = el('div.seg');
  for (const opt of options) {
    const [value, label] = Array.isArray(opt) ? opt : [opt, titleCase(opt)];
    const btn = el('button', { type: 'button', class: value === current ? 'on' : '', text: label });
    btn.onclick = () => {
      Array.from(wrap.children).forEach((c) => c.classList.remove('on'));
      btn.classList.add('on');
      onPick?.(value);
    };
    wrap.appendChild(btn);
  }
  return wrap;
}

export function button({ label, icon: ico, onClick, variant = '', size = '', shimmer = false, disabled = false, title, type = 'button' } = {}) {
  const classes = ['btn', variant, size].filter(Boolean).join(' ');
  const inner = el('span.shimmer-inner', {}, ico ? icon(ico) : null, label);
  const node = shimmer
    ? el('button', { class: `${classes} shimmer`, type, title, disabled }, inner)
    : el('button', { class: classes, type, title, disabled }, ico ? icon(ico) : null, label);
  if (onClick) node.addEventListener('click', onClick);
  return node;
}

/* ── JSON tree ───────────────────────────────────────────────────────── */
export function jsonTree(value, depth = 0) {
  const host = el('div.jt');
  const build = (val, key, level) => {
    const rowEl = el('div.jt-row');
    if (val !== null && typeof val === 'object') {
      const isArr = Array.isArray(val);
      const entries = Object.entries(val);
      const collapsed = level > 1 && entries.length > 6;
      const toggle = el('span.jt-toggle', { text: collapsed ? '▸' : '▾' });
      const label = el('span', {}, key !== null ? el('span.jt-key', { text: `${key}: ` }) : null,
        el('span.jt-meta', { text: isArr ? `array(${entries.length})` : `object(${entries.length})` }));
      rowEl.appendChild(toggle);
      rowEl.appendChild(label);
      const children = el('div.jt-children');
      for (const [k, v] of entries) children.appendChild(build(v, isArr ? `[${k}]` : k, level + 1));
      if (collapsed) children.style.display = 'none';
      toggle.onclick = () => {
        const hidden = children.style.display === 'none';
        children.style.display = hidden ? '' : 'none';
        toggle.textContent = hidden ? '▾' : '▸';
      };
      const node = el('div', {}, rowEl, children);
      if (level > 0) node.className = 'jt-node';
      return node;
    }
    rowEl.appendChild(el('span.jt-toggle'));
    rowEl.appendChild(el('span', {}, key !== null ? el('span.jt-key', { text: `${key}: ` }) : null,
      val === null ? el('span.jt-null', { text: 'null' })
        : typeof val === 'string' ? el('span.jt-str', { text: JSON.stringify(val) })
          : typeof val === 'number' ? el('span.jt-num', { text: String(val) })
            : el('span.jt-bool', { text: String(val) })));
    const node = el('div', {}, rowEl);
    if (level > 0) node.className = 'jt-node';
    return node;
  };
  host.appendChild(build(value, null, depth));
  return host;
}

/* ── data table ──────────────────────────────────────────────────────── */
const columnValue = (row, key) => {
  if (isPlainObject(row)) {
    if (key in row) return row[key];
    const camel = key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
    if (camel in row) return row[camel];
    return undefined;
  }
  return row;
};

export function dataTable(rows, { columns, maxCols = 7, onRow, emptyText = 'No rows' } = {}) {
  const list = Array.isArray(rows) ? rows : [rows];
  if (!list.length) return empty({ icon: 'filter', title: emptyText, desc: 'Run an action to populate this view.' });

  let keys = columns;
  if (!keys) {
    const set = new Set();
    for (const r of list.slice(0, 60)) if (isPlainObject(r)) Object.keys(r).forEach((k) => set.add(k));
    keys = Array.from(set);
    if (keys.length > maxCols) {
      const priority = ['id', 'name', 'title', 'check_id', 'severity', 'status', 'confidence', 'method', 'url', 'target', 'host', 'created_at', 'updated_at'];
      keys = [...keys].sort((a, b) => {
        const ia = priority.indexOf(a); const ib = priority.indexOf(b);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      }).slice(0, maxCols);
    }
  }
  if (!keys.length) return el('pre.code', { text: JSON.stringify(rows, null, 2) });

  let sortKey = null; let sortDir = 1;
  const thead = el('thead');
  const tbody = el('tbody');
  const table = el('table.data', {}, thead, tbody);
  const wrap = el('div.table-wrap', {}, table);

  const renderHead = () => {
    clear(thead);
    const tr = el('tr');
    for (const key of keys) {
      const active = sortKey === key;
      tr.appendChild(el('th', {
        text: titleCase(key),
        onclick: () => {
          sortDir = active ? -sortDir : 1;
          sortKey = key;
          paint();
        },
      }, active ? el('span.sort', { text: sortDir > 0 ? '▲' : '▼' }) : null));
    }
    thead.appendChild(tr);
  };

  const cellFor = (row, key) => {
    const v = columnValue(row, key);
    if (v === undefined || v === null) return el('td.faint', { text: '—' });
    if (typeof v === 'boolean') return el('td', {}, badge(v ? 'yes' : 'no', v ? 'ok' : ''));
    if (Array.isArray(v)) return el('td', { class: 'mono', text: `[${v.length}]`, title: JSON.stringify(v) });
    if (isPlainObject(v)) return el('td', { class: 'mono', text: preview(v), title: JSON.stringify(v) });
    const s = String(v);
    if (['severity', 'risk'].includes(key)) return el('td', {}, sevBadge(s));
    if (['status', 'state', 'job_state'].includes(key)) return el('td', {}, statusBadge(s));
    if (key.endsWith('_at') || key === 'created_at') return el('td', { text: timeAgo(s), title: s });
    if (key === 'id' || key.endsWith('_id')) {
      const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-/i.test(s);
      return el('td', { class: 'mono', text: isUuid ? shortId(s) : s, title: s });
    }
    if (s.length > 80) return el('td', { text: `${s.slice(0, 80)}…`, title: s });
    return el('td', { text: s, title: s });
  };

  const paint = () => {
    renderHead();
    clear(tbody);
    const ordered = sortKey
      ? [...list].sort((a, b) => {
        const av = columnValue(a, sortKey); const bv = columnValue(b, sortKey);
        if (av === bv) return 0;
        if (av === undefined || av === null) return 1;
        if (bv === undefined || bv === null) return -1;
        return (typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av).localeCompare(String(bv))) * sortDir;
      })
      : list;
    for (const r of ordered) {
      const tr = el('tr');
      if (onRow) { tr.style.cursor = 'pointer'; tr.onclick = () => onRow(r); }
      for (const key of keys) tr.appendChild(cellFor(r, key));
      tbody.appendChild(tr);
    }
  };
  paint();
  wrap.refresh = paint;
  return wrap;
}

/* ── html preview ────────────────────────────────────────────────────── */
export function previewHtml(html, title = 'Preview') {
  const blob = new Blob([html], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const frame = el('iframe', {
    src: url,
    sandbox: '',
    style: { width: '100%', height: '70vh', border: '1px solid var(--line)', borderRadius: '12px', background: '#fff' },
    title,
  });
  const drawer = openDrawer({
    title,
    sub: 'Rendered in-app — no external resources are loaded',
    width: 'min(1000px, 100vw)',
    body: frame,
    foot: [
      button({ label: 'Download HTML', icon: 'download', onClick: () => download(`${title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.html`, html, 'text/html') }),
      el('span.spacer'),
      button({ label: 'Close', onClick: closeDrawer }),
    ],
  });
  const cleanup = () => setTimeout(() => URL.revokeObjectURL(url), 500);
  document.getElementById('drawerRoot').addEventListener('click', (e) => { if (e.target.closest('[data-close-drawer]')) cleanup(); }, { once: true });
  return drawer;
}

/* ── result panel ────────────────────────────────────────────────────── */
export function resultPanel({ title = 'Result', hint = 'Output of the last action', span = 'col-12', maxHeight } = {}) {
  const body = el('div.result-body');
  const meta = el('span.result-meta', { text: hint });
  const tabsHost = el('div.tabs', { style: { borderBottom: '0' } });
  const actions = el('div.btn-row');
  let data = null;
  let mode = 'auto';

  const setActions = () => {
    clear(actions);
    if (data === null) return;
    actions.appendChild(el('div.seg', {},
      tabButton('Rendered', 'render'), tabButton('Raw', 'raw'),
    ));
    actions.appendChild(button({
      label: '', icon: 'copy', size: 'sm', title: 'Copy output',
      onClick: async () => {
        await copyText(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
        toast({ type: 'ok', title: 'Copied to clipboard' });
      },
    }));
    actions.appendChild(button({
      label: '', icon: 'download', size: 'sm', title: 'Download JSON',
      onClick: () => download(`fablescope-${Date.now()}.json`, JSON.stringify(data, null, 2), 'application/json'),
    }));
    if (typeof data === 'string' && /^\s*<(?:!doctype|html|section|div|table)/i.test(data)) {
      actions.appendChild(button({
        label: 'Preview', icon: 'globe', size: 'sm',
        onClick: () => previewHtml(data, `${title} preview`),
      }));
    }
  };

  const tabButton = (label, next) => {
    const btn = el('button', { type: 'button', class: mode === next ? 'on' : '', text: label });
    btn.onclick = () => {
      mode = next;
      Array.from(btn.parentNode.children).forEach((c) => c.classList.toggle('on', c === btn));
      paint();
    };
    return btn;
  };

  const paint = () => {
    clear(body);
    if (maxHeight) body.style.maxHeight = `${maxHeight}px`;
    if (data === null) {
      body.appendChild(empty({ icon: 'terminal', title: 'No output yet', desc: hint }));
      return;
    }
    if (mode === 'raw' || typeof data === 'string') {
      body.appendChild(el('pre.code', { text: typeof data === 'string' ? data : JSON.stringify(data, null, 2) }));
      return;
    }
    if (Array.isArray(data)) {
      body.appendChild(dataTable(data, { emptyText: 'Empty result set' }));
    } else if (isPlainObject(data)) {
      const scalars = Object.entries(data).filter(([, v]) => v === null || typeof v !== 'object');
      const nested = Object.entries(data).filter(([, v]) => v !== null && typeof v === 'object');
      if (scalars.length) body.appendChild(el('div', { style: { padding: '12px 13px' } }, dataTable(scalars.map(([k, v]) => ({ field: k, value: v })), { columns: ['field', 'value'] })));
      if (nested.length) body.appendChild(jsonTree(Object.fromEntries(nested)));
    } else {
      body.appendChild(el('pre.code', { text: String(data) }));
    }
  };

  const api = {
    node: card({
      title, desc: hint, icon: 'terminal', span,
      actions,
      body: el('div.result', {}, el('div.result-bar', {}, tabsHost, el('span.spacer'), meta), body),
      spot: false,
    }),
    get data() { return data; },
    set(value, note) {
      data = value;
      mode = 'auto';
      const count = Array.isArray(value) ? `${value.length} rows` : isPlainObject(value) ? `${Object.keys(value).length} keys` : `${String(value).length} chars`;
      meta.textContent = `${count}${note ? ` · ${note}` : ''}`;
      clear(tabsHost);
      setActions();
      paint();
      return api;
    },
    loading(note = 'running…') {
      clear(body);
      body.appendChild(skeletonRows(4));
      meta.textContent = note;
      setActions();
    },
    fail(message) {
      body.appendChild(empty({ icon: 'alert', title: 'Command failed', desc: message }));
      meta.textContent = 'error';
      toast({ type: 'err', title: 'Command failed', msg: message });
    },
    clear() { data = null; clear(tabsHost); setActions(); paint(); },
  };
  paint();
  setActions();
  return api;
}

/* ── run helper ──────────────────────────────────────────────────────── */
export async function run(fn, panel, { label = 'Command', success } = {}) {
  if (panel) panel.loading(`${label}…`);
  try {
    const out = await fn();
    if (panel) panel.set(out, new Date().toLocaleTimeString());
    if (success) toast({ type: 'ok', title: success });
    return out;
  } catch (err) {
    if (panel) panel.fail(err.message);
    else toast({ type: 'err', title: `${label} failed`, msg: err.message });
    return undefined;
  }
}

/* ── drawer ──────────────────────────────────────────────────────────── */
let drawerCleanup = null;
export function openDrawer({ title, sub, body, foot, width }) {
  const root = document.getElementById('drawerRoot');
  const host = document.getElementById('drawer');
  clear(host);
  if (width) host.style.width = width;
  host.appendChild(el('div.drawer-head',
    el('div', { style: { minWidth: 0 } }, el('h3', { text: title }), sub ? el('div.sub', { text: sub }) : null),
    el('button.ghost-ico', { type: 'button', 'aria-label': 'Close', onclick: closeDrawer }, icon('x')),
  ));
  host.appendChild(el('div.drawer-body', {}, body));
  if (foot) host.appendChild(el('div.drawer-foot', {}, foot));
  root.hidden = false;
  const onKey = (e) => { if (e.key === 'Escape') closeDrawer(); };
  document.addEventListener('keydown', onKey);
  drawerCleanup = () => document.removeEventListener('keydown', onKey);
  return { close: closeDrawer };
}

export function closeDrawer() {
  const root = document.getElementById('drawerRoot');
  if (!root || root.hidden) return;
  root.hidden = true;
  drawerCleanup?.();
  drawerCleanup = null;
}

/* ── confirm ─────────────────────────────────────────────────────────── */
export function confirmAction({ title, message, confirmLabel = 'Confirm', danger = false }) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (settled) return; settled = true; resolve(v); drawer.close(); };
    const drawer = openDrawer({
      title,
      sub: 'This action is recorded in the audit log.',
      width: 'min(460px, 100vw)',
      body: el('p', { text: message, style: { fontSize: '12.5px', color: 'var(--text-2)', lineHeight: '1.6' } }),
      foot: [
        button({ label: 'Cancel', onClick: () => done(false) }),
        el('span.spacer'),
        button({ label: confirmLabel, variant: danger ? 'danger' : 'primary', onClick: () => done(true) }),
      ],
    });
    document.getElementById('drawerRoot').addEventListener('click', (e) => { if (e.target.closest('[data-close-drawer]')) done(false); }, { once: true });
  });
}

/* ── misc ────────────────────────────────────────────────────────────── */
export function keyValueList(obj, { columns = 2 } = {}) {
  const wrap = el('div', { style: { display: 'grid', gridTemplateColumns: `repeat(auto-fit, minmax(200px, 1fr))`, gap: '10px' } });
  for (const [k, v] of Object.entries(obj || {})) {
    wrap.appendChild(el('div', { style: { display: 'flex', flexDirection: 'column', gap: '2px', minWidth: 0 } },
      el('span.faint', { style: { fontSize: '10px', textTransform: 'uppercase', letterSpacing: '.08em' }, text: titleCase(k) }),
      el('span', { style: { fontSize: '12.3px', wordBreak: 'break-word' }, text: v === null || v === undefined ? '—' : String(v) }),
    ));
  }
  return wrap;
}

export function scopedNotice(store) {
  const authorized = store.authorizations?.length > 0;
  return el('div.card', { style: { borderColor: authorized ? 'rgba(61,220,151,.25)' : 'rgba(255,182,72,.22)' } },
    el('div.card-body', { style: { flexDirection: 'row', alignItems: 'center', gap: '10px' } },
      el('span.row-ico', {}, icon(authorized ? 'unlock' : 'lock')),
      el('div', { style: { minWidth: 0 } },
        el('div.card-title', { text: authorized ? 'Engagement is authorized' : 'Live actions are locked' }),
        el('div.card-desc', { text: authorized
          ? `Network execution is permitted for ${store.scope.allow.length} in-scope target(s). Every run is audited.`
          : 'Add a scope and record an authorization on the Engagement page before running live probes, scans or external tools.' }),
      ),
    ),
  );
}
