/* Application state: engagement selection, scope, authorization, theme, feed. */

import { invoke } from './bridge.js';

const LS = 'fablescope.ui.v1';

const load = () => {
  try { return JSON.parse(localStorage.getItem(LS)) || {}; } catch { return {}; }
};
const saved = load();

const listeners = new Set();
const persistKeys = ['projectId', 'theme', 'sidebarOpen', 'autoRefresh'];

export const store = {
  projectId: saved.projectId || null,
  projects: [],
  scope: { allow: [], deny: [] },
  authorizations: [],
  config: null,
  modules: [],
  theme: saved.theme || 'dark',
  sidebarOpen: saved.sidebarOpen !== false,
  autoRefresh: saved.autoRefresh !== false,
  events: [],
  eventCount: 0,
  info: null,
  booted: false,
};

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function emit(topic, detail) {
  for (const fn of listeners) fn(topic, detail);
}

export function set(patch, topic = 'state') {
  Object.assign(store, patch);
  for (const key of persistKeys) {
    if (key in patch) {
      try { localStorage.setItem(LS, JSON.stringify({ ...load(), [key]: patch[key] })); } catch { /* ignore quota */ }
    }
  }
  emit(topic, patch);
}

export const activeProject = () => store.projects.find((p) => p.id === store.projectId) || null;
export const projectName = () => activeProject()?.name || null;

export function setTheme(theme) {
  set({ theme }, 'theme');
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
}

/** Authorization helper: are all targets covered by the project's scope? */
export function isAuthorized() {
  const live = store.authorizations.filter((a) => !a.revoked_at && !(a.expires_at && new Date(a.expires_at) < new Date()));
  return live.length > 0;
}

export function scopeSummary() {
  const { allow = [], deny = [] } = store.scope || {};
  if (!allow.length) return 'no scope set';
  return `${allow.length} allow${deny.length ? ` · ${deny.length} deny` : ''}`;
}

export async function refreshProjects() {
  const projects = await invoke('list_projects');
  const list = Array.isArray(projects) ? projects : [];
  set({ projects: list });
  if (!list.some((p) => p.id === store.projectId)) {
    set({ projectId: list[0]?.id ?? null });
  }
  await refreshScope();
  return list;
}

export async function refreshScope() {
  if (!store.projectId) { set({ scope: { allow: [], deny: [] }, authorizations: [] }); return; }
  try {
    const [scope, auths] = await Promise.all([
      invoke('get_scope', { projectId: store.projectId }),
      invoke('list_authorizations', { projectId: store.projectId }).catch(() => []),
    ]);
    set({ scope: scope || { allow: [], deny: [] }, authorizations: Array.isArray(auths) ? auths : [] });
  } catch {
    set({ scope: { allow: [], deny: [] }, authorizations: [] });
  }
}

export function pushEvent(evt) {
  const entry = { ...evt, _received: Date.now() };
  store.events.unshift(entry);
  if (store.events.length > 250) store.events.length = 250;
  store.eventCount += 1;
  emit('event', entry);
}

export function csvList(value) {
  return String(value ?? '')
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
