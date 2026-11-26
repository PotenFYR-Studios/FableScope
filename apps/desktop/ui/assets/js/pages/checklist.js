import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon, timeAgo, shortId, titleCase } from '../core/dom.js';
import { pageHeader, card, button, textField, selectField, areaField, dataTable, run, resultPanel, empty, badge, statusBadge, openDrawer, closeDrawer, toast, meter, confirmAction } from '../core/ui.js';

const STATUSES = [
  ['not_started', 'Not started'], ['in_progress', 'In progress'], ['pass', 'Pass'],
  ['fail', 'Fail'], ['potential', 'Potential'], ['false_positive', 'False positive'],
  ['not_applicable', 'Not applicable'], ['blocked', 'Blocked'],
];

const TONE = { pass: 'ok', fail: 'danger', potential: 'warn', in_progress: 'warn', blocked: 'danger', false_positive: 'info', not_applicable: 'info', not_started: '' };

export default {
  id: 'checklist',
  title: 'Checklist',
  group: 'Assurance',
  icon: 'checklist',
  subtitle: 'OWASP WSTG / ASVS / API Top 10 coverage with per-check evidence and gated tool execution.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Checklist output', hint: 'Update a check or export the review' });

    page.appendChild(pageHeader({
      eyebrow: 'assurance',
      title: 'OWASP checklist',
      sub: 'Every check carries a status, confidence and notes. Only confirmed checks become findings, which keeps false positives out of reports.',
      actions: [
        button({ label: 'Templates', icon: 'layers', onClick: loadTemplates }),
        button({ label: 'Export', icon: 'download', variant: 'primary', shimmer: true, onClick: () => exportConfirmed() }),
      ],
    }));

    /* coverage -------------------------------------------------------- */
    const summaryHost = el('div.grid-4');
    page.appendChild(summaryHost);

    /* toolbar + table -------------------------------------------------- */
    const templateSelect = selectField({ label: 'Template', options: [['owasp-web-minimal', 'OWASP WSTG (web, minimal)']], value: 'owasp-web-minimal' });
    const toolbar = el('div.card-head', { style: { gap: '10px', flexWrap: 'wrap' } },
      el('span.ch-ico', {}, icon('checklist', 'ch')),
      el('div', { style: { minWidth: 0 } }, el('div.card-title', { text: 'Review items' }), el('div.card-desc', { text: 'Click a row to update status, notes and promote to a finding' })),
      el('div.spacer'),
      el('div.btn-row', {},
        button({ label: 'Apply template', icon: 'plus', size: 'sm', onClick: () => act(() => invoke('seed_checklist_template', { projectId: store.projectId, templateId: templateSelect.value }), 'Apply template', load) }),
        button({ label: 'Refresh', icon: 'refresh', size: 'sm', title: 'Reload checklist rows for this engagement', onClick: load }),
      ),
    );
    const filterRow = el('div', { style: { display: 'flex', gap: '6px', padding: '10px 14px', flexWrap: 'wrap', borderBottom: '1px solid var(--line)' } });
    const tableHost = el('div.card-body.tight');
    const tableCard = el('section.card.col-12', {},
      toolbar,
      templateSelect.parentNode ? templateSelect : null,
      filterRow,
      tableHost,
    );
    // Place the template selector under the header for clarity.
    const templateStrip = el('div', { style: { padding: '0 14px 12px' } }, el('div', { style: { maxWidth: '320px' } }, templateSelect));
    tableCard.insertBefore(templateStrip, filterRow);
    page.appendChild(tableCard);

    page.appendChild(out.node);

    /* state ----------------------------------------------------------- */
    let items = [];
    let filter = 'all';
    const FILTERS = [['all', 'All'], ['open', 'Open'], ['issues', 'Issues'], ['pass', 'Pass']];

    function paintFilters() {
      filterRow.innerHTML = '';
      for (const [value, label] of FILTERS) {
        const count = countFor(value);
        const btn = el('button', { type: 'button', class: `badge ${filter === value ? 'accent' : ''}`, style: { cursor: 'pointer', height: '24px', padding: '0 10px' } },
          `${label}`, el('span', { style: { opacity: '.65', marginLeft: '4px' }, text: String(count) }));
        btn.onclick = () => { filter = value; paintFilters(); paintTable(); };
        filterRow.appendChild(btn);
      }
    }

    function countFor(kind) {
      if (kind === 'all') return items.length;
      if (kind === 'open') return items.filter((i) => ['not_started', 'in_progress'].includes(i.status)).length;
      if (kind === 'issues') return items.filter((i) => ['fail', 'potential', 'blocked'].includes(i.status)).length;
      return items.filter((i) => i.status === 'pass').length;
    }

    function filtered() {
      if (filter === 'all') return items;
      if (filter === 'open') return items.filter((i) => ['not_started', 'in_progress'].includes(i.status));
      if (filter === 'issues') return items.filter((i) => ['fail', 'potential', 'blocked'].includes(i.status));
      return items.filter((i) => i.status === 'pass');
    }

    function paintSummary() {
      summaryHost.innerHTML = '';
      const total = items.length;
      const closed = items.filter((i) => ['pass', 'fail', 'not_applicable', 'false_positive'].includes(i.status)).length;
      const issues = items.filter((i) => ['fail', 'potential', 'blocked'].includes(i.status)).length;
      const pct = total ? Math.round((closed / total) * 100) : 0;
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('checklist')), el('span.stat-label', { text: 'Coverage' })),
        el('div.stat-value', { text: `${pct}%` }),
        el('div.stat-foot', { text: `${closed} of ${total} checks closed` }),
        el('div', { style: { marginTop: '6px' } }, meter(pct, pct > 75 ? 'ok' : pct > 40 ? 'warn' : 'danger')),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('flag')), el('span.stat-label', { text: 'Issues' })),
        el('div.stat-value', { text: String(issues) }),
        el('div.stat-foot', { text: 'fail · potential · blocked' }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('clock')), el('span.stat-label', { text: 'In progress' })),
        el('div.stat-value', { text: String(items.filter((i) => i.status === 'in_progress').length) }),
        el('div.stat-foot', { text: 'actively being tested' }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('check')), el('span.stat-label', { text: 'Passed' })),
        el('div.stat-value', { text: String(items.filter((i) => i.status === 'pass').length) }),
        el('div.stat-foot', { text: 'validated as secure' }),
      ));
    }

    function paintTable() {
      tableHost.innerHTML = '';
      const rows = filtered();
      if (!store.projectId) {
        tableHost.appendChild(empty({ icon: 'folder', title: 'No engagement selected', desc: 'Pick an engagement to load its checklist.' }));
        return;
      }
      if (!rows.length) {
        tableHost.appendChild(empty({ icon: 'checklist', title: 'No checks in this view', desc: 'Seed a template or change the filter.' }));
        return;
      }
      tableHost.appendChild(dataTable(rows.map((i) => ({
        check_id: i.check_id,
        title: i.title,
        category: i.category,
        status: i.status,
        severity: i.severity,
        confidence: i.confidence,
        updated_at: i.updated_at,
      })), {
        columns: ['check_id', 'title', 'category', 'status', 'severity', 'confidence', 'updated_at'],
        onRow: (row) => openCheck(items.find((i) => i.check_id === row.check_id)),
      }));
    }

    function openCheck(item) {
      if (!item) return;
      const notes = areaField({ label: 'Notes / evidence summary', value: item.notes || '', rows: 4, hint: 'This text lands in the report and on the promoted finding.' });
      const target = textField({ label: 'Target for live run', placeholder: 'https://app.example.com', hint: 'Only used by “Run mapped tool”.' });
      const statusHost = el('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '6px' } });
      let status = item.status;
      const paintStatus = () => {
        statusHost.innerHTML = '';
        for (const [value, label] of STATUSES) {
          const chip = el('button', {
            type: 'button', class: `badge ${status === value ? TONE[value] || 'accent' : ''}`,
            style: { cursor: 'pointer', height: '24px', padding: '0 10px' }, text: label,
          });
          chip.onclick = () => { status = value; paintStatus(); };
          statusHost.appendChild(chip);
        }
      };
      paintStatus();

      openDrawer({
        title: item.title || item.check_id,
        sub: `${item.check_id} · ${item.category || 'uncategorised'} · severity ${item.severity || 'info'}`,
        body: [
          el('div.row', {}, statusBadge(item.status), item.finding_id ? badge('finding linked', 'accent') : null,
            el('span.spacer'), el('span.faint', { style: { fontSize: '11px' }, text: `updated ${timeAgo(item.updated_at)}` })),
          el('div.field', {}, el('span.field-label', { text: 'Status' }), statusHost),
          notes,
          el('div', {}, el('span.field-label', { text: 'Mapped tool execution' }), target),
          el('p.faint', { style: { fontSize: '11px' }, text: 'Live execution requires the project authorization and an explicit run authorization payload. Output is captured as evidence.' }),
        ],
        foot: [
          button({
            label: 'Promote to finding', icon: 'flag',
            onClick: async () => {
              const sev = item.severity || 'medium';
              const ok = await confirmAction({ title: 'Promote check to finding?', message: `A ${sev} finding will be created from ${item.check_id} using the current notes as description.`, confirmLabel: 'Promote' });
              if (!ok) return;
              await act(() => invoke('promote_check_to_finding', { projectId: store.projectId, checkId: item.check_id, severity: sev, title: null }), 'Promote', load);
              closeDrawer();
            },
          }),
          el('span.spacer'),
          button({ label: 'Cancel', onClick: closeDrawer }),
          button({
            label: 'Run mapped tool', icon: 'play',
            onClick: async () => {
              if (!target.value) { toast({ type: 'err', title: 'Target required' }); return; }
              const ok = await confirmAction({ title: 'Run mapped tool?', message: `A live tool run will be executed against ${target.value}. Only do this on systems you are authorized to test.`, confirmLabel: 'Run' });
              if (!ok) return;
              await act(() => invoke('run_check', {
                projectId: store.projectId,
                checkId: item.check_id,
                target: target.value,
                authorizationJson: JSON.stringify({ tier: 'high', authorized: true, reason: 'authorized checklist execution', actor: 'operator' }),
              }), 'Run check', load);
            },
          }),
          button({
            label: 'Save', icon: 'check', variant: 'primary',
            onClick: async () => {
              await act(() => invoke('update_checklist_item', { projectId: store.projectId, checkId: item.check_id, status, notes: notes.value || null }), 'Update check', load);
              closeDrawer();
            },
          }),
        ],
      });
    }

    async function act(fn, label, after) {
      const res = await run(fn, out, { label, success: `${label} complete` });
      if (res !== undefined && after) after();
      return res;
    }

    async function load() {
      if (!store.projectId) { items = []; paintFilters(); paintSummary(); paintTable(); return; }
      items = (await invoke('list_checklist', { projectId: store.projectId }).catch(() => [])) || [];
      paintFilters();
      paintSummary();
      paintTable();
    }

    async function loadTemplates() {
      const rows = await invoke('list_checklist_templates').catch(() => []);
      if (Array.isArray(rows) && rows.length) {
        templateSelect.input.innerHTML = '';
        for (const t of rows) templateSelect.input.appendChild(el('option', { value: t.id, text: `${t.name} (${t.item_count ?? t.items?.length ?? '—'})` }));
      }
      out.set(rows, 'checklist templates');
    }

    async function exportConfirmed() {
      openDrawer({
        title: 'Export checklist review',
        sub: 'Confirmed-check exports for the report appendix',
        width: 'min(460px, 100vw)',
        body: el('div.form-stack', {},
          button({ label: 'JSON (full review)', icon: 'download', block: true, onClick: () => act(() => invoke('export_confirmed_checklist', { projectId: store.projectId }), 'Export JSON') }),
          button({ label: 'CSV', icon: 'download', block: true, onClick: () => act(() => invoke('export_confirmed_checklist_csv', { projectId: store.projectId }), 'Export CSV') }),
          button({ label: 'HTML appendix', icon: 'download', block: true, onClick: () => act(() => invoke('export_confirmed_checklist_html', { projectId: store.projectId }), 'Export HTML') }),
        ),
        foot: [el('span.spacer'), button({ label: 'Close', onClick: closeDrawer })],
      });
    }

    load();
    page._onShow = load;
    return page;
  },
};
