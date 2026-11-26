import { invoke, isPreview } from '../core/bridge.js';
import { store, activeProject, projectName, scopeSummary, isAuthorized } from '../core/state.js';
import { el, icon, titleCase, timeAgo, shortId } from '../core/dom.js';
import { pageHeader, card, statCard, ring, badge, button, empty, meteors } from '../core/ui.js';

const MODULE_ICON = {
  recon: 'radar', web: 'globe', api: 'network', cloud: 'layers', ad: 'users', wifi: 'wifi',
  redteam: 'crosshair', mobile: 'phone', passwords: 'key', reporting: 'file', settings: 'settings', dashboard: 'grid',
};

export default {
  id: 'dashboard',
  title: 'Overview',
  group: 'Workspace',
  icon: 'grid',
  subtitle: 'Live engagement posture across recon, testing coverage and findings.',

  render(nav) {
    const page = el('div.page');

    /* hero ------------------------------------------------------------- */
    const hero = el('section.hero.beam',
      el('div.hero-grid',
        el('div.hero-text',
          el('span.eyebrow', {}, icon('sparkles'), store.projectId ? 'active engagement' : 'getting started'),
          el('h1', {}, el('span.gradient-text', { text: projectName() ? projectName() : 'FableScope' })),
          el('p', { text: store.projectId
            ? 'Scope-guarded reconnaissance, adaptive fuzzing, OWASP checklist coverage and evidence-backed reporting in one workspace.'
            : 'Create an engagement to record its authorization scope. Everything in FableScope is denied by default until the engagement is authorized.' }),
          el('div.hero-actions',
            button({
              label: isAuthorized() ? (store.projectId ? 'Open recon console' : 'Create engagement') : 'Set up scope & authorization',
              icon: isAuthorized() ? 'radar' : 'shield',
              variant: 'primary',
              shimmer: true,
              onClick: () => nav(isAuthorized() ? (store.projectId ? 'recon' : 'engagement') : 'engagement'),
            }),
            button({ label: 'Checklist coverage', icon: 'checklist', onClick: () => nav('checklist') }),
            button({ label: 'Reports', icon: 'file', onClick: () => nav('reports') }),
          ),
          heroMeta(nav),
        ),
        coverageBlock(),
      ),
    );
    meteors(hero, 14);
    page.appendChild(hero);

    /* stats ------------------------------------------------------------ */
    const statsHost = el('div.grid-4');
    page.appendChild(statsHost);

    /* activity + modules ---------------------------------------------- */
    const activityCard = card({ title: 'Live activity', desc: 'Events pushed from the Rust bus', icon: 'activity', span: 'col-7', body: el('div.card-body.tight', {}, el('div.rows', { id: 'dashEvents' }, activitySkeleton())) });
    const moduleCard = card({ title: 'Module matrix', desc: 'Capability status per module', icon: 'layers', span: 'col-5', body: el('div.card-body.tight', {}, el('div.rows', { id: 'dashModules' }, activitySkeleton())) });
    page.appendChild(el('div.bento', {}, activityCard, moduleCard));

    /* quick actions ---------------------------------------------------- */
    const quick = card({
      title: 'Jump back in', desc: 'The shortest path to the next useful action', icon: 'zap', span: 'col-12', spot: false,
      body: el('div.card-body', {},
        el('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' } },
          ...QUICK.map((q) => button({ label: q.label, icon: q.icon, onClick: () => nav(q.page), class: '' })),
        ),
      ),
    });
    page.appendChild(quick);

    /* load ------------------------------------------------------------- */
    const load = async () => {
      try {
        const s = await invoke('dashboard_stats', { projectId: store.projectId });
        const values = [
          { label: 'Findings', value: s.findings, icon: 'flag', glow: 'rgba(255,93,108,.16)' },
          { label: 'Checklist items', value: s.checklist_items, icon: 'checklist', glow: 'rgba(124,92,255,.16)' },
          { label: 'Recon results', value: s.recon_results, icon: 'radar', glow: 'rgba(34,211,238,.16)' },
          { label: 'Audit records', value: s.audit_log, icon: 'shield', glow: 'rgba(61,220,151,.14)' },
        ];
        values.forEach((v, i) => {
          const node = statCard({ ...v, animate: true, foot: i === 0 ? 'confirmed & potential issues' : i === 1 ? 'OWASP WSTG template' : i === 2 ? 'persisted probe rows' : 'append-only entries' });
          node.style.animationDelay = `${i * 40}ms`;
          statsHost.appendChild(node);
        });
      } catch (err) {
        statsHost.appendChild(el('div.card', {}, el('div.card-body', {}, empty({ icon: 'alert', title: 'Could not read dashboard stats', desc: err.message }))));
      }

      try {
        const mods = await invoke('list_modules');
        const host = page.querySelector('#dashModules');
        host.innerHTML = '';
        (mods || []).forEach((m) => {
          const tone = m.status === 'implemented' ? 'ok' : m.status === 'adapter' ? 'warn' : '';
          host.appendChild(el('div.row-item',
            el('span.row-ico', {}, icon(MODULE_ICON[m.id] || 'layers')),
            el('div.row-main',
              el('span.row-title', { text: m.name }),
              el('span.row-sub', { text: m.description }),
            ),
            el('div.row-right', {}, el('span', { title: m.status === 'adapter' ? 'Analysis and planning run locally; live collection needs external tools, hardware or explicit authorization.' : 'Fully implemented in this build' }, badge(m.status === 'adapter' ? 'gated' : m.status, tone))),
          ));
        });
      } catch { /* module list is cosmetic */ }

      try {
        const events = await invoke('list_events', { projectId: store.projectId, jobId: null, kind: null, limit: 12 });
        paintEvents(page.querySelector('#dashEvents'), events || [], nav);
      } catch { /* ignore */ }
    };

    page._onShow = load;
    load();
    return page;
  },
};

const QUICK = [
  { label: 'Smart fuzz a target', icon: 'zap', page: 'recon' },
  { label: 'Crawl & analyze web', icon: 'globe', page: 'web' },
  { label: 'Run OWASP checklist', icon: 'checklist', page: 'checklist' },
  { label: 'Validate with OOB', icon: 'radio', page: 'oob' },
  { label: 'Analyze AD exports', icon: 'users', page: 'ad' },
  { label: 'Export a report', icon: 'file', page: 'reports' },
];

function activitySkeleton() {
  const wrap = el('div', { style: { padding: '13px' } });
  for (let i = 0; i < 5; i += 1) wrap.appendChild(el('div.skel', { style: { width: `${88 - i * 9}%`, height: '12px', marginBottom: '9px' } }));
  return wrap;
}

function heroMeta(nav) {
  const allow = store.scope?.allow?.length ?? 0;
  const authorized = isAuthorized();
  const auth = store.authorizations?.find((a) => !a.revoked_at);
  return el('div.hero-meta',
    el('button.meta-chip', { type: 'button', class: allow ? 'ok' : 'warn', onclick: () => nav('engagement') },
      icon('shield'),
      el('span', { text: allow ? `scope: ${scopeSummary()}` : 'scope: none set — live runs blocked' }),
    ),
    authorized
      ? el('button.meta-chip', { type: 'button', class: 'ok', onclick: () => nav('engagement') },
        icon('unlock'),
        el('span', { text: `authorized${auth?.authorization_ref ? ` · ${auth.authorization_ref}` : ''}` }),
      )
      : null,
  );
}

function coverageBlock() {
  const host = el('div', { style: { display: 'flex', alignItems: 'center', gap: '14px', flex: '0 0 auto' } });
  const ringHost = el('div', {}, ring(0, '–'));
  const text = el('div', { style: { display: 'flex', flexDirection: 'column', gap: '3px' } },
    el('span', { style: { fontSize: '11px', color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: '.09em', fontWeight: '600' }, text: 'Checklist coverage' }),
    el('span', { style: { fontSize: '12.5px', color: 'var(--text-2)' }, text: 'loading…' }),
  );
  host.appendChild(ringHost);
  host.appendChild(text);

  invoke('list_checklist', { projectId: store.projectId || '' })
    .then((items) => {
      const list = Array.isArray(items) ? items : [];
      const closed = list.filter((i) => ['pass', 'fail', 'not_applicable', 'false_positive'].includes(i.status)).length;
      const fails = list.filter((i) => i.status === 'fail' || i.status === 'potential').length;
      const pct = list.length ? Math.round((closed / list.length) * 100) : 0;
      ringHost.innerHTML = '';
      ringHost.appendChild(ring(pct, `${pct}%`));
      const issueLabel = fails === 1 ? '1 open issue' : `${fails} open issues`;
      text.lastChild.textContent = list.length
        ? `${closed}/${list.length} checks closed${fails ? ` · ${issueLabel}` : ''}`
        : 'no checklist seeded yet';
    })
    .catch(() => { text.lastChild.textContent = 'checklist unavailable'; });

  return host;
}

function paintEvents(host, events, nav) {
  if (!host) return;
  host.innerHTML = '';
  const list = Array.isArray(events) ? events : [];
  if (!list.length) {
    host.appendChild(empty({
      icon: 'activity',
      title: 'No events recorded yet',
      desc: 'Bus events stream here in realtime as commands run. Start with a scoped probe.',
      action: button({ label: 'Open recon console', icon: 'radar', size: 'sm', onClick: () => nav?.('recon') }),
    }));
    return;
  }
  for (const e of list.slice(0, 12)) {
    const kind = String(e.kind ?? 'event');
    host.appendChild(el('div.row-item',
      el('span.row-ico', {}, icon(kind.includes('fail') ? 'alert' : kind.includes('complete') ? 'check' : 'activity')),
      el('div.row-main',
        el('span.row-title', { text: titleCase(kind) }),
        el('span.row-sub', { text: e.module ? `${e.module}${e.job_id ? ` · job ${shortId(e.job_id)}` : ''}` : 'system' }),
      ),
      el('div.row-right', {}, el('span.faint', { style: { fontSize: '10.5px' }, text: timeAgo(e.at) })),
    ));
  }
}
