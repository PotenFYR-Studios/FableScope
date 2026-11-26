import { invoke } from '../core/bridge.js';
import { store, set, refreshProjects, refreshScope, csvList, isAuthorized } from '../core/state.js';
import { el, icon, timeAgo, shortId, copyText, download, titleCase } from '../core/dom.js';
import { pageHeader, card, button, empty, textField, areaField, stack, dataTable, run, resultPanel, toast, confirmAction, openDrawer, closeDrawer, badge, divider } from '../core/ui.js';

export default {
  id: 'engagement',
  title: 'Engagement',
  group: 'Workspace',
  icon: 'folder',
  subtitle: 'Projects, authorization scope and the audit trail that every action writes to.',

  render(nav) {
    const page = el('div.page');
    const out = resultPanel({ title: 'Engagement action output', hint: 'Select an action to see its result' });

    page.appendChild(pageHeader({
      eyebrow: 'authorization first',
      title: 'Engagement & scope',
      sub: 'FableScope is deny-by-default. A project holds the scope allow-list, recorded authorization and everything produced against it.',
      actions: [
        button({ label: 'New engagement', icon: 'plus', variant: 'primary', shimmer: true, onClick: () => openCreate((p) => { set({ projectId: p.id }); reload(); }) }),
        button({ label: 'Import bundle', icon: 'upload', onClick: () => openImport((p) => { if (p?.id) set({ projectId: p.id }); reload(); }) }),
      ],
    }));

    const projectsHost = el('div.grid-3');
    page.appendChild(projectsHost);

    /* scope + authorization -------------------------------------------- */
    const allow = areaField({ label: 'Allow-list', placeholder: 'app.example.com\nexample.com', hint: 'One host, domain or URL per line. Suffix matching applies to subdomains.' });
    const deny = areaField({ label: 'Deny-list', placeholder: 'admin.example.com\nbilling.example.com', hint: 'Always blocked, even if the allow-list covers it.', rows: 3 });
    const saveScope = button({
      label: 'Save scope', icon: 'shield', variant: 'primary',
      onClick: () => run(() => invoke('save_scope', {
        projectId: store.projectId,
        allow: csvList(allow.value),
        deny: csvList(deny.value),
      }), out, { label: 'Save scope', success: 'Scope saved' }).then(reload),
    });

    const scopeCard = card({
      title: 'Scope policy', desc: 'Enforced by the Rust scope guard before any packet is sent', icon: 'shield', span: 'col-6',
      body: el('div.card-body', {}, stack(allow, deny), el('div.btn-row', {}, saveScope, button({ label: 'Reload', icon: 'refresh', onClick: reload }))),
      foot: el('span.faint', { style: { fontSize: '11px' }, text: 'Scope is checked per target; out-of-scope requests are rejected, not merely logged.' }),
    });

    const by = textField({ label: 'Authorized by', placeholder: 'client name / ticket owner' });
    const ref = textField({ label: 'Authorization reference', placeholder: 'ROE-2026-014' });
    const expires = textField({ label: 'Expires', type: 'date', hint: 'Optional hard stop for this authorization.' });
    const authorize = button({
      label: 'Record authorization', icon: 'unlock', variant: 'primary',
      onClick: () => run(() => invoke('authorize_project', {
        projectId: store.projectId,
        allow: csvList(allow.value),
        deny: csvList(deny.value),
        authorizedBy: by.value,
        authorizationRef: ref.value,
        expiresAt: expires.value ? new Date(`${expires.value}T23:59:59Z`).toISOString() : null,
      }), out, { label: 'Authorize', success: 'Authorization recorded' }).then(reload),
    });

    const authCard = card({
      title: 'Authorization record', desc: 'Written to the audit log and required by live runners', icon: 'lock', span: 'col-6',
      body: el('div.card-body', {},
        el('div.form-grid', {}, by, ref, expires),
        el('div.btn-row', {}, authorize),
        el('p.faint', { style: { fontSize: '11px' }, text: 'Recording an authorization is an operator attestation. Live probes, scans and external tool runs carry an explicit run-authorization payload as well.' }),
      ),
    });

    page.appendChild(el('div.bento', {}, scopeCard, authCard));

    /* authorizations table --------------------------------------------- */
    const authHost = el('div.card-body.tight');
    const authTableCard = card({
      title: 'Recorded authorizations', desc: 'Revoke to instantly re-lock live execution', icon: 'check', span: 'col-12',
      body: authHost,
    });
    page.appendChild(authTableCard);

    /* timeline + search ------------------------------------------------ */
    const searchInput = textField({ label: 'Search this project', placeholder: 'endpoint, finding, check id…' });
    const searchCard = card({
      title: 'Project search', desc: 'Full-text across checklist, findings, assets and recon', icon: 'search', span: 'col-5',
      body: el('div.card-body', {}, searchInput,
        el('div.btn-row', {}, button({ label: 'Search', icon: 'search', onClick: () => run(() => invoke('search_project', { projectId: store.projectId, query: searchInput.value, limit: 100 }), out, { label: 'Search' }) })),
      ),
    });
    const timelineCard = card({
      title: 'Timeline', desc: 'Chronological history of this engagement', icon: 'clock', span: 'col-7',
      body: el('div.card-body', {},
        el('div.btn-row', {},
          button({ label: 'Load timeline', icon: 'clock', onClick: () => run(() => invoke('project_timeline', { projectId: store.projectId }), out, { label: 'Timeline' }) }),
          button({ label: 'Export bundle', icon: 'download', onClick: () => run(() => invoke('export_project', { projectId: store.projectId }), out, { label: 'Export' }) }),
        ),
      ),
    });
    page.appendChild(el('div.bento', {}, searchCard, timelineCard));

    /* maintenance ------------------------------------------------------ */
    const backupPath = textField({ label: 'Backup file', value: 'fablescope-backup.db', hint: 'Relative to the app data directory unless absolute.' });
    page.appendChild(card({
      title: 'Database', desc: 'Local SQLite store — backup, vacuum and integrity checks', icon: 'database', span: 'col-12',
      body: el('div.card-body', {},
        el('div.form-grid', {}, backupPath),
        el('div.btn-row', {},
          button({ label: 'Backup', icon: 'download', onClick: () => run(() => invoke('backup_database', { path: backupPath.value }), out, { label: 'Backup', success: 'Backup written' }) }),
          button({ label: 'Maintenance', icon: 'refresh', onClick: () => run(() => invoke('db_maintenance'), out, { label: 'Maintenance' }) }),
          button({ label: 'Export current project', icon: 'file', onClick: () => run(() => invoke('export_project', { projectId: store.projectId }), out, { label: 'Export' }) }),
        ),
      ),
    }));

    page.appendChild(out.node);

    /* data ------------------------------------------------------------- */
    async function reload() {
      try {
        const [projects, scope] = await Promise.all([
          invoke('list_projects'),
          store.projectId ? invoke('get_scope', { projectId: store.projectId }) : Promise.resolve({ allow: [], deny: [] }),
        ]);
        store.projects = Array.isArray(projects) ? projects : [];
        store.scope = scope || { allow: [], deny: [] };
        if (!store.projects.some((p) => p.id === store.projectId)) set({ projectId: store.projects[0]?.id ?? null });
        allow.value = (store.scope.allow || []).join('\n');
        deny.value = (store.scope.deny || []).join('\n');
        paintProjects(projectsHost, store.projects, nav);
        await reloadAuth();
        set({}, 'engagement');
      } catch (err) {
        projectsHost.innerHTML = '';
        projectsHost.appendChild(card({ span: 'col-12', body: el('div.card-body', {}, empty({ icon: 'alert', title: 'Could not load engagements', desc: err.message })) }));
      }
    }

    async function reloadAuth() {
      if (!store.projectId) {
        authHost.innerHTML = '';
        authHost.appendChild(empty({ icon: 'lock', title: 'Select an engagement', desc: 'Authorizations are recorded per project.' }));
        return;
      }
      const auths = await invoke('list_authorizations', { projectId: store.projectId }).catch(() => []);
      store.authorizations = Array.isArray(auths) ? auths : [];
      authHost.innerHTML = '';
      if (!store.authorizations.length) {
        authHost.appendChild(empty({ icon: 'lock', title: 'No authorization recorded', desc: 'Live execution stays locked until an authorization exists for this engagement.' }));
        return;
      }
      authHost.appendChild(dataTable(store.authorizations.map((a) => ({
        ...a,
        state: a.revoked_at ? 'revoked' : (a.expires_at && new Date(a.expires_at) < new Date()) ? 'expired' : 'active',
        scope: (a.allow || []).join(', '),
      })), {
        columns: ['state', 'authorized_by', 'authorization_ref', 'scope', 'expires_at', 'created_at'],
        onRow: (row) => openAuthorization(row),
      }));
    }

    function openAuthorization(row) {
      openDrawer({
        title: 'Authorization record',
        sub: row.authorization_ref || shortId(row.id),
        body: [
          el('div', { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' } },
            ...[['State', row.state], ['Authorized by', row.authorized_by], ['Reference', row.authorization_ref], ['Recorded', timeAgo(row.created_at)], ['Expires', row.expires_at || 'never'], ['Id', row.id]].map(([k, v]) => el('div', {}, el('div.faint', { style: { fontSize: '10px', textTransform: 'uppercase', letterSpacing: '.08em' }, text: k }), el('div', { class: k === 'Id' ? 'mono' : '', style: { fontSize: '12px' }, text: v ?? '—' })))
          ),
          el('div', {}, el('div.faint', { style: { fontSize: '10px', textTransform: 'uppercase', letterSpacing: '.08em' }, text: 'Allow-list' }),
            el('pre.code', { text: (row.allow || []).join('\n') || '—' })),
          el('div', {}, el('div.faint', { style: { fontSize: '10px', textTransform: 'uppercase', letterSpacing: '.08em' }, text: 'Deny-list' }),
            el('pre.code', { text: (row.deny || []).join('\n') || '—' })),
        ],
        foot: row.revoked_at ? null : [
          el('span.spacer'),
          button({
            label: 'Revoke', icon: 'lock', variant: 'danger',
            onClick: async () => {
              const ok = await confirmAction({ title: 'Revoke authorization?', message: 'Live execution is re-locked immediately. The record stays in the audit log.', confirmLabel: 'Revoke', danger: true });
              if (!ok) return;
              await run(() => invoke('revoke_authorization', { authId: row.id }), out, { label: 'Revoke', success: 'Authorization revoked' });
              closeDrawer();
              await reloadAuth();
            },
          }),
        ],
      });
    }

    reload();
    page._onShow = reload;
    return page;
  },
};

export function paintProjects(host, projects, nav) {
  host.innerHTML = '';
  if (!projects.length) {
    host.appendChild(card({ span: 'col-12', body: el('div.card-body', {}, empty({ icon: 'folder', title: 'No engagements yet', desc: 'Create one to get a seeded OWASP WSTG checklist and a scope guard.' })) }));
    return;
  }
  for (const p of projects) {
    const active = p.id === store.projectId;
    host.appendChild(el('div.card.project-card.spot', {
      style: active ? { borderColor: 'rgba(124,92,255,.45)', boxShadow: '0 0 0 1px rgba(124,92,255,.25), 0 18px 40px -28px rgba(124,92,255,.9)' } : {},
      onclick: (e) => {
        if (e.target.closest('button')) return;
        set({ projectId: p.id });
        refreshScope();
        nav('dashboard');
      },
    },
    el('div.card-body',
      el('div.pc-head',
        el('span.pc-avatar', { text: (p.name || '?').slice(0, 2).toUpperCase() }),
        el('div.pc-body',
          el('div.pc-name', { text: p.name }),
          el('div.pc-id', { text: p.id }),
        ),
        active ? badge('active', 'accent') : null,
      ),
      el('div.pc-metrics',
        el('div.pc-metric', {}, el('b', { text: '—' }), el('small', { text: 'findings' })),
        el('div.pc-metric', {}, el('b', { text: '—' }), el('small', { text: 'checks' })),
        el('div.pc-metric', {}, el('b', { text: timeAgo(p.updated_at || p.created_at) }), el('small', { text: 'updated' })),
      ),
      el('div.btn-row', { style: { marginTop: '10px' } },
        button({ label: active ? 'Selected' : 'Select', icon: 'check', size: 'sm', onClick: (e) => { e.stopPropagation(); set({ projectId: p.id }); refreshScope(); paintProjects(host, projects, nav); } }),
        button({ label: 'Open', icon: 'play', size: 'sm', onClick: (e) => { e.stopPropagation(); set({ projectId: p.id }); refreshScope(); nav('dashboard'); } }),
        button({
          label: '', icon: 'trash', size: 'sm', title: 'Delete engagement',
          onClick: async (e) => {
            e.stopPropagation();
            const ok = await confirmAction({ title: `Delete “${p.name}”?`, message: 'The project, its checklist, findings and recon rows are removed. This cannot be undone.', confirmLabel: 'Delete', danger: true });
            if (!ok) return;
            await invoke('delete_project', { projectId: p.id }).then(() => {
              toast({ type: 'ok', title: 'Engagement deleted' });
              refreshProjects().then(() => paintProjects(host, store.projects, nav));
            }).catch((err) => toast({ type: 'err', title: 'Delete failed', msg: err.message }));
          },
        }),
      ),
    )));
  }
}

export function openCreate(onCreated) {
  const name = textField({ label: 'Engagement name', placeholder: 'ACME external perimeter 2026', required: true, hint: 'A minimal OWASP WSTG checklist is seeded automatically.' });
  const drawer = openDrawer({
    title: 'New engagement',
    sub: 'Creates a project, a scope policy and a seeded checklist.',
    body: el('div.form-stack', {}, name),
    foot: [
      el('span.spacer'),
      button({ label: 'Cancel', onClick: closeDrawer }),
      button({
        label: 'Create', icon: 'plus', variant: 'primary',
        onClick: async () => {
          if (!name.value) { toast({ type: 'err', title: 'Name required' }); return; }
          try {
            const project = await invoke('create_project', { name: name.value });
            await refreshProjects();
            toast({ type: 'ok', title: 'Engagement created', msg: project.name });
            closeDrawer();
            onCreated?.(project);
          } catch (err) { toast({ type: 'err', title: 'Create failed', msg: err.message }); }
        },
      }),
    ],
  });
  setTimeout(() => name.input.focus(), 60);
  return drawer;
}

export function openImport(onImported) {
  const area = areaField({ label: 'Project bundle JSON', placeholder: '{"project": {…}, "checklist": [], …}', rows: 12, hint: 'Output of “Export bundle” from another workspace.' });
  const drawer = openDrawer({
    title: 'Import project bundle',
    width: 'min(680px, 100vw)',
    body: el('div.form-stack', {}, area, button({ label: 'Load a bundle file', icon: 'upload', onClick: () => pickFile((text) => { area.value = text; }) })),
    foot: [
      el('span.spacer'),
      button({ label: 'Cancel', onClick: closeDrawer }),
      button({
        label: 'Import', icon: 'upload', variant: 'primary',
        onClick: async () => {
          try {
            const result = await invoke('import_project', { bundleJson: area.value });
            await refreshProjects();
            toast({ type: 'ok', title: 'Bundle imported' });
            closeDrawer();
            onImported?.(result);
          } catch (err) { toast({ type: 'err', title: 'Import failed', msg: err.message }); }
        },
      }),
    ],
  });
  return drawer;
}

export function pickFile(onText) {
  const input = el('input', { type: 'file', accept: '.json,.txt,.xml,.sdl,.graphql,.log,.csv,.md', style: { display: 'none' } });
  input.onchange = () => {
    const file = input.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => onText(String(reader.result ?? ''));
    reader.readAsText(file);
    input.remove();
  };
  document.body.appendChild(input);
  input.click();
}
