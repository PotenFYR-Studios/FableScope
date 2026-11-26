/* FableScope desktop shell: navigation, routing, command palette, live events. */

import { invoke, onBusEvent, isPreview, getLatency, eventsAvailable, pollEvents } from './core/bridge.js';
import { store, set, setTheme, refreshProjects, refreshScope, scopeSummary } from './core/state.js';
import { el, icon, clear, timeAgo, shortId } from './core/dom.js';
import { toast, openDrawer, closeDrawer, button, empty } from './core/ui.js';

import dashboard from './pages/dashboard.js';
import engagement, { openCreate, openImport } from './pages/engagement.js';
import recon from './pages/recon.js';
import web from './pages/web.js';
import oob from './pages/oob.js';
import toolkit from './pages/toolkit.js';
import wordlists from './pages/wordlists.js';
import checklist from './pages/checklist.js';
import findings from './pages/findings.js';
import ad from './pages/ad.js';
import wireless from './pages/wireless.js';
import redteam from './pages/redteam.js';
import mobile from './pages/mobile.js';
import reports from './pages/reports.js';
import operations from './pages/operations.js';
import audit from './pages/audit.js';
import settings from './pages/settings.js';

const PAGES = [engagement, dashboard, recon, web, oob, toolkit, wordlists, checklist, findings, ad, wireless, redteam, mobile, reports, operations, audit, settings];
const BY_ID = new Map(PAGES.map((p) => [p.id, p]));
const GROUP_ORDER = ['Workspace', 'Offensive', 'Assurance', 'Specialist', 'Deliver', 'Operate'];

const NAV_ORDER = ['dashboard', 'engagement', 'recon', 'web', 'oob', 'toolkit', 'wordlists', 'checklist', 'findings', 'ad', 'wireless', 'redteam', 'mobile', 'reports', 'operations', 'audit', 'settings'];

let currentId = null;
let sidebarEls = new Map();

/* ── boot ─────────────────────────────────────────────────────────────── */
async function boot() {
  setTheme(store.theme);
  document.documentElement.dataset.theme = store.theme;

  buildNav();
  wireChrome();
  wirePalette();

  try {
    await refreshProjects();
    const info = await invoke('app_info');
    store.info = info;
    const health = await invoke('health').catch(() => 'unknown');
    setEngine(health, info);
  } catch (err) {
    setEngine('offline', null);
    toast({ type: 'err', title: 'Backend unavailable', msg: err.message, timeout: 9000 });
  }

  if (isPreview) {
    const mode = document.getElementById('sbMode');
    if (mode) mode.textContent = 'preview mode — no backend attached';
    toast({ type: 'info', title: 'Browser preview', msg: 'Open the desktop app for live data. Sample rows are labelled.', timeout: 5200 });
  }

  syncProjectChrome();

  /* live bus events (push when available, polling fallback otherwise) */
  const seenEvents = new Set();
  const ingest = (payload) => {
    const key = payload?.id || `${payload?.kind}-${payload?.at}`;
    if (seenEvents.has(key)) return;
    seenEvents.add(key);
    store.events.unshift({ ...payload, _received: Date.now() });
    if (store.events.length > 200) store.events.length = 200;
    store.eventCount += 1;
    const count = document.getElementById('sbEvents');
    if (count) count.textContent = `${store.eventCount} events`;
    const dashEvents = document.getElementById('dashEvents');
    if (dashEvents && currentId === 'dashboard') dashEvents.prepend(eventRow(payload));
    if (payload?.kind && /fail|error|cancel/i.test(payload.kind)) {
      toast({ type: 'err', title: `Bus: ${payload.kind}`, msg: payload.module || 'system' });
    }
  };

  onBusEvent(ingest);
  if (!eventsAvailable && !isPreview) {
    setInterval(async () => {
      const rows = await pollEvents(25);
      if (Array.isArray(rows)) [...rows].reverse().forEach(ingest);
    }, 6000);
  }

  window.addEventListener('fs:latency', () => {
    const pill = document.getElementById('latency');
    if (pill) pill.textContent = `${getLatency() ?? '—'} ms`;
  });

  window.addEventListener('hashchange', route);
  route();
}

/* ── navigation ───────────────────────────────────────────────────────── */
function buildNav() {
  const nav = document.getElementById('nav');
  clear(nav);
  for (const group of GROUP_ORDER) {
    const items = NAV_ORDER.map((id) => BY_ID.get(id)).filter((p) => p && p.group === group);
    if (!items.length) continue;
    const section = el('div.nav-group', {}, el('div.nav-label', { text: group }));
    for (const page of items) {
      const btn = el('button.nav-item', { type: 'button', title: page.title, onclick: () => go(page.id) },
        icon(page.icon),
        el('span', { text: page.title }),
      );
      sidebarEls.set(page.id, btn);
      section.appendChild(btn);
    }
    nav.appendChild(section);
  }
}

function go(id) {
  if (!BY_ID.has(id)) return;
  location.hash = `#/${id}`;
}

function route() {
  const id = (location.hash.replace(/^#\/?/, '') || 'dashboard').split('?')[0];
  const page = BY_ID.get(id) || BY_ID.get('dashboard');
  const main = document.getElementById('main');
  clear(main);

  currentId = page.id;
  for (const [pid, node] of sidebarEls) node.classList.toggle('active', pid === page.id);

  try {
    const view = page.render(go);
    main.appendChild(view);
    if (currentId !== page.id) return;
    view.dataset.pageId = page.id;
  } catch (err) {
    main.appendChild(el('div.page', {}, empty({ icon: 'alert', title: 'Page failed to render', desc: err.message })));
  }

  document.title = `FableScope · ${page.title}`;
  paintCrumbs(page);
  if (document.getElementById('sidebar').classList.contains('open')) toggleSidebar(false);
  main.scrollTop = 0;
  if (store.sidebarOpen === false && window.innerWidth > 820) toggleSidebar(false);
}

function paintCrumbs(page) {
  const crumbs = document.getElementById('crumbs');
  clear(crumbs);
  crumbs.appendChild(el('span', { text: store.projects.find((p) => p.id === store.projectId)?.name || 'No engagement' }));
  crumbs.appendChild(el('span.sep', { text: '/' }));
  crumbs.appendChild(el('span', { class: 'here', text: page.title }));
}

function toggleSidebar(force) {
  const sidebar = document.getElementById('sidebar');
  const open = force === undefined ? !sidebar.classList.contains('open') : force;
  sidebar.classList.toggle('open', open);
  set({ sidebarOpen: open });
}

/* ── chrome ───────────────────────────────────────────────────────────── */
function wireChrome() {
  document.getElementById('themeToggle').onclick = () => {
    const next = store.theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
  };
  document.getElementById('paletteBtn').onclick = () => openPalette();
  document.getElementById('searchTrigger').onclick = () => openPalette();
  document.getElementById('projectSwitch').onclick = () => openProjectPicker();
  document.getElementById('authChip').onclick = () => go('engagement');
  document.getElementById('navToggle').onclick = () => toggleSidebar();
  document.getElementById('paletteRoot').addEventListener('click', (e) => {
    if (e.target.closest('[data-close-palette]')) closePalette();
  });
  document.getElementById('drawerRoot').addEventListener('click', (e) => {
    if (e.target.closest('[data-close-drawer]')) closeDrawer();
  });

  document.addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
    if (e.key === 'Escape') { closePalette(); closeDrawer(); return; }
    if (mod && e.key.toLowerCase() === 'r') { e.preventDefault(); go(currentId || 'dashboard'); return; }
    if (mod && e.key.toLowerCase() === 'e') { e.preventDefault(); go('engagement'); return; }
    if (e.key === '?' && !isTyping()) { e.preventDefault(); openShortcuts(); }
  });
}

function setEngine(state, info) {
  const isUp = state && !/error|offline|down/i.test(String(state));
  const dot = document.getElementById('engineDot');
  const label = document.getElementById('engineState');
  const pill = document.getElementById('enginePill');
  if (dot) dot.classList.toggle('down', !isUp);
  if (label) label.textContent = isPreview ? 'preview (no backend)' : isUp ? 'operational' : 'offline';
  if (pill) pill.style.display = isPreview ? 'none' : '';
  const db = document.getElementById('sbDb');
  if (db && info?.db_path) db.textContent = isPreview ? 'preview fixtures' : `sqlite · ${shortPath(info.db_path)}`;
  const version = document.getElementById('engineVersion');
  if (version && info?.version) version.textContent = `v${info.version}`;
}

const shortPath = (p) => {
  const parts = String(p).split(/[\\/]/);
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : p;
};

function syncProjectChrome() {
  const project = store.projects.find((p) => p.id === store.projectId);
  const nameNode = document.getElementById('activeProjectName');
  if (nameNode) nameNode.textContent = project?.name || 'No project selected';

  const chip = document.getElementById('authChip');
  const label = document.getElementById('authLabel');
  const authorized = store.authorizations?.length > 0;
  chip?.classList.toggle('authorized', authorized);
  if (label) label.textContent = authorized ? 'authorized' : 'not authorized';

  const scope = document.getElementById('sbScope');
  if (scope) scope.textContent = `scope: ${scopeSummary()}`;

  const crumbPage = BY_ID.get(currentId);
  if (crumbPage) paintCrumbs(crumbPage);
}

/* ── project picker ───────────────────────────────────────────────────── */
function openProjectPicker() {
  const list = el('div.rows');
  const paint = () => {
    list.innerHTML = '';
    if (!store.projects.length) {
      list.appendChild(empty({ icon: 'folder', title: 'No engagements yet', desc: 'Create one to set a scope and seed a checklist.' }));
      return;
    }
    for (const p of store.projects) {
      list.appendChild(el('button.row-item', {
        type: 'button',
        style: { width: '100%', textAlign: 'left', background: p.id === store.projectId ? 'var(--accent-soft)' : 'transparent', border: '0', cursor: 'pointer' },
        onclick: async () => {
          set({ projectId: p.id });
          await refreshScope();
          syncProjectChrome();
          closeDrawer();
          go('dashboard');
        },
      },
      el('span.row-ico', {}, icon('folder')),
      el('div.row-main', {}, el('span.row-title', { text: p.name }), el('span.row-sub', { text: p.id })),
      p.id === store.projectId ? icon('check') : null,
      ));
    }
  };
  paint();
  openDrawer({
    title: 'Switch engagement',
    sub: 'Scope and authorization follow the selected project',
    width: 'min(520px, 100vw)',
    body: list,
    foot: [
      button({ label: 'New', icon: 'plus', onClick: () => openCreate(async () => { paint(); syncProjectChrome(); go('engagement'); }) }),
      el('span.spacer'),
      button({ label: 'Import', icon: 'upload', onClick: () => openImport(async () => { await refreshProjects(); paint(); syncProjectChrome(); }) }),
    ],
  });
}

/* ── command palette ──────────────────────────────────────────────────── */
let paletteIndex = 0;
let paletteResults = [];

function paletteCommands() {
  const cmds = [];
  for (const id of NAV_ORDER) {
    const p = BY_ID.get(id);
    if (p) cmds.push({ group: 'Navigate', label: p.title, hint: p.group, icon: p.icon, run: () => go(id) });
  }
  cmds.push(
    { group: 'Action', label: 'New engagement', hint: 'project', icon: 'plus', keys: 'new project', run: () => openCreate(async () => { go('engagement'); }) },
    { group: 'Action', label: 'Import project bundle', hint: 'project', icon: 'upload', run: () => openImport(async () => { await refreshProjects(); }) },
    { group: 'Action', label: 'Refresh projects & scope', hint: 'sync', icon: 'refresh', run: () => refreshAll() },
    { group: 'Action', label: 'Toggle theme', hint: 'appearance', icon: 'sun', run: () => setTheme(store.theme === 'dark' ? 'light' : 'dark') },
    { group: 'Action', label: 'Backup local database', hint: 'maintenance', icon: 'database', run: () => invoke('backup_database', { path: 'fablescope-backup.db' }).then(() => toast({ type: 'ok', title: 'Backup written' })).catch((e) => toast({ type: 'err', title: 'Backup failed', msg: e.message })) },
    { group: 'Action', label: 'Triage recon results', hint: 'recon', icon: 'filter', run: () => invoke('triage_recon', { projectId: store.projectId }).then(() => toast({ type: 'ok', title: 'Triage complete' })).catch((e) => toast({ type: 'err', title: 'Triage failed', msg: e.message })) },
    { group: 'Action', label: 'Export Markdown report', hint: 'report', icon: 'file', run: () => go('reports') },
    { group: 'Action', label: 'Keyboard shortcuts', hint: 'help', icon: 'terminal', keys: 'keys help', run: () => openShortcuts() },
  );
  return cmds;
}

const ALL_CMDS = () => paletteCommands();

function openPalette() {
  const root = document.getElementById('paletteRoot');
  const input = document.getElementById('paletteQuery');
  root.hidden = false;
  input.value = '';
  paletteIndex = 0;
  paintPalette('');
  setTimeout(() => input.focus(), 30);
}

function closePalette() {
  const root = document.getElementById('paletteRoot');
  if (root) root.hidden = true;
}

function paintPalette(query) {
  const list = document.getElementById('paletteList');
  clear(list);
  const q = query.trim().toLowerCase();
  const cmds = ALL_CMDS();
  paletteResults = q
    ? cmds.map((c) => ({ c, score: scoreMatch(c, q) })).filter((x) => x.score > 0).sort((a, b) => b.score - a.score).map((x) => x.c)
    : cmds;
  paletteResults = paletteResults.slice(0, 40);
  paletteIndex = Math.min(paletteIndex, Math.max(0, paletteResults.length - 1));

  if (!paletteResults.length) {
    list.appendChild(el('div.pal-empty', { text: `No commands match “${query}”` }));
  }
  let lastGroup = null;
  paletteResults.forEach((cmd, i) => {
    if (cmd.group !== lastGroup) {
      list.appendChild(el('div.pal-group', { text: cmd.group }));
      lastGroup = cmd.group;
    }
    const item = el('div.pal-item', { class: i === paletteIndex ? 'on' : '' },
      icon(cmd.icon || 'chevron'),
      el('span', { text: cmd.label }),
      cmd.hint ? el('span.pal-key', { text: cmd.hint }) : null,
    );
    item.onclick = () => { closePalette(); cmd.run(); };
    item.onmouseenter = () => { paletteIndex = i; highlightPalette(); };
    list.appendChild(item);
  });
  document.getElementById('paletteCount').textContent = `${paletteResults.length} results`;
}

function highlightPalette() {
  const items = Array.from(document.querySelectorAll('#paletteList .pal-item'));
  items.forEach((n, i) => n.classList.toggle('on', i === paletteIndex));
  items[paletteIndex]?.scrollIntoView({ block: 'nearest' });
}

function scoreMatch(cmd, q) {
  const hay = `${cmd.label} ${cmd.hint || ''} ${cmd.keys || ''} ${cmd.group}`.toLowerCase();
  if (hay.startsWith(q)) return 100;
  if (hay.includes(q)) return 60;
  let qi = 0;
  for (const ch of hay) if (ch === q[qi]) qi += 1;
  return qi === q.length ? 20 : 0;
}

function wirePalette() {
  const input = document.getElementById('paletteQuery');
  input.addEventListener('input', () => { paletteIndex = 0; paintPalette(input.value); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); paletteIndex = Math.min(paletteIndex + 1, paletteResults.length - 1); highlightPalette(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); paletteIndex = Math.max(paletteIndex - 1, 0); highlightPalette(); }
    else if (e.key === 'Enter') { e.preventDefault(); const cmd = paletteResults[paletteIndex]; if (cmd) { closePalette(); cmd.run(); } }
  });
}

function openShortcuts() {
  const rows = [
    ['Ctrl K', 'Command palette'],
    ['Ctrl R', 'Reload current page'],
    ['Ctrl E', 'Open engagement'],
    ['?', 'Shortcuts'],
    ['Esc', 'Close overlays'],
  ];
  openDrawer({
    title: 'Keyboard shortcuts',
    sub: 'Fast paths for operators who live on the keyboard',
    width: 'min(420px, 100vw)',
    body: el('div.rows', {}, ...rows.map(([k, label]) => el('div.row-item',
      el('div.row-main', {}, el('span.row-title', { text: label })),
      el('div.row-right', {}, el('kbd', { text: k })),
    ))),
    foot: [el('span.spacer'), button({ label: 'Close', onClick: closeDrawer })],
  });
}

/* ── helpers ──────────────────────────────────────────────────────────── */
function eventRow(evt) {
  return el('div.row-item',
    el('span.row-ico', {}, icon('activity')),
    el('div.row-main',
      el('span.row-title', { text: evt.kind || 'event' }),
      el('span.row-sub', { text: evt.module || 'system' }),
    ),
    el('div.row-right', {}, el('span.faint', { style: { fontSize: '10.5px' }, text: timeAgo(evt.at || evt._received) })),
  );
}

async function refreshAll() {
  try {
    await refreshProjects();
    await refreshScope();
    syncProjectChrome();
    go(currentId || 'dashboard');
    toast({ type: 'ok', title: 'Projects refreshed' });
  } catch (err) {
    toast({ type: 'err', title: 'Refresh failed', msg: err.message });
  }
}

const isTyping = () => /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '');

boot();
