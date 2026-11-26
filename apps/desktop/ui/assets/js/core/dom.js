/* DOM + formatting helpers. No framework, no build step. */

/** Create an element: el('div.card.spot#id', { attrs, on: {click} }, child…). */
export function el(spec, props = {}, ...kids) {
  const m = /^([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)$/.exec(spec) || [];
  const tag = m[1] || 'div';
  const node = document.createElement(tag);
  for (const token of (m[2] || '').match(/[.#][\w-]+/g) || []) {
    if (token[0] === '.') node.classList.add(token.slice(1));
    else node.id = token.slice(1);
  }
  if (props && (props.nodeType || Array.isArray(props) || typeof props === 'string')) {
    kids = [props, ...kids];
    props = {};
  }
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class' || k === 'className') { String(v).split(/\s+/).filter(Boolean).forEach((c) => node.classList.add(c)); }
    else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
    else if (k === 'style') node.setAttribute('style', v);
    else if (k === 'text') node.textContent = v;
    else if (k === 'html') node.innerHTML = v;
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (k === 'attrs') for (const [ak, av] of Object.entries(v)) node.setAttribute(ak, av);
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, String(v));
  }
  append(node, kids);
  return node;
}

export function append(node, kids) {
  for (const kid of kids.flat(6)) {
    if (kid === null || kid === undefined || kid === false || kid === '') continue;
    node.appendChild(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

export function icon(name, cls = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', `i ${cls}`.trim());
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.appendChild(use);
  return svg;
}

export const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); return node; };
export const qs = (sel, root = document) => root.querySelector(sel);
export const qsa = (sel, root = document) => Array.from(root.querySelectorAll(sel));

/* ── formatting ──────────────────────────────────────────────────────── */
const nf = new Intl.NumberFormat();
export const fmtInt = (n) => (typeof n === 'number' ? nf.format(n) : String(n ?? '—'));

export function shortId(v, len = 8) {
  const s = String(v ?? '');
  const last = s.includes(':') ? s.split(':').pop() : s;
  return last.length > len ? `${last.slice(0, len)}…` : last;
}

export function timeAgo(input) {
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return '—';
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 45) return 'just now';
  if (s < 90) return '1 min ago';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

export function clock(input = Date.now()) {
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function bytes(n) {
  if (!Number.isFinite(n)) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0; let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
}

export function titleCase(v) {
  return String(v ?? '').replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function severityOf(obj = {}) {
  const raw = String(obj.severity ?? obj.risk ?? obj.confidence ?? '').toLowerCase();
  return ['critical', 'high', 'medium', 'low', 'info'].includes(raw) ? raw : 'info';
}

export function statusTone(status) {
  const s = String(status ?? '').toLowerCase();
  if (['pass', 'confirmed', 'completed', 'complete', 'ok', 'success', 'authorized', 'active', 'running', 'done'].includes(s)) return 'ok';
  if (['fail', 'failed', 'error', 'cancelled', 'canceled', 'revoked', 'denied', 'blocked'].includes(s)) return 'danger';
  if (['potential', 'pending', 'queued', 'in_progress', 'warning', 'paused', 'suspected'].includes(s)) return 'warn';
  if (['not_started', 'todo', 'idle', 'draft', 'n/a', 'not_applicable'].includes(s)) return 'info';
  return '';
}

/* ── clipboard & files ───────────────────────────────────────────────── */
export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
}

export function download(filename, content, mime = 'text/plain') {
  const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Render a value as a compact one-line preview. */
export function preview(v) {
  if (v === null) return 'null';
  if (v === undefined) return '—';
  if (Array.isArray(v)) return `[${v.length}]`;
  if (typeof v === 'object') return `{${Object.keys(v).length}}`;
  const s = String(v);
  return s.length > 90 ? `${s.slice(0, 90)}…` : s;
}
