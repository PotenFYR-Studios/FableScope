import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon, timeAgo, shortId, copyText, download, titleCase } from '../core/dom.js';
import { pageHeader, card, button, textField, selectField, areaField, dataTable, run, resultPanel, empty, badge, sevBadge, openDrawer, closeDrawer, toast, keyValueList } from '../core/ui.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export default {
  id: 'findings',
  title: 'Findings',
  group: 'Assurance',
  icon: 'flag',
  subtitle: 'Confirmed issues with CVSS scoring, retest history and severity distribution.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Findings output', hint: 'Load, rank or score findings' });

    page.appendChild(pageHeader({
      eyebrow: 'assurance',
      title: 'Findings',
      sub: 'Only checks promoted with evidence appear here. Retests are recorded per finding so closure is auditable.',
      actions: [
        button({ label: 'Load findings', icon: 'refresh', onClick: load }),
        button({ label: 'Rank', icon: 'activity', onClick: () => act(() => invoke('rank_project_findings', { projectId: store.projectId, weightsJson: null, limit: 50 }), 'Rank findings') }),
      ],
    }));

    const summaryHost = el('div.grid-4');
    page.appendChild(summaryHost);

    const tableHost = el('div.card-body.tight');
    const findingsCard = card({
      title: 'Finding register', desc: 'Click a finding for evidence and retest history', icon: 'flag', span: 'col-8',
      body: tableHost,
    });

    /* CVSS ------------------------------------------------------------- */
    const vector = textField({ label: 'CVSS vector', value: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', hint: 'v3.1 vectors; v4.0 is supported by the CLI.' });
    const cvssCard = card({
      title: 'CVSS calculator', desc: 'Score a vector before attaching it to a finding', icon: 'shield', span: 'col-4',
      body: el('div.card-body', {},
        vector,
        button({ label: 'Calculate', icon: 'activity', variant: 'primary', block: true, onClick: () => act(() => invoke('calc_cvss', { vector: vector.value }), 'CVSS') }),
        el('div.card-foot', { style: { padding: '10px 0 0', border: '0' } },
          el('span.faint', { style: { fontSize: '11px' }, text: 'Scores are computed locally — nothing leaves the machine.' })),
      ),
    });

    page.appendChild(el('div.bento', {}, findingsCard, cvssCard));

    page.appendChild(out.node);

    async function act(fn, label) {
      return run(fn, out, { label });
    }

    async function load() {
      if (!store.projectId) {
        tableHost.innerHTML = '';
        tableHost.appendChild(empty({ icon: 'folder', title: 'No engagement selected' }));
        return;
      }
      const rows = (await invoke('list_findings', { projectId: store.projectId }).catch(() => [])) || [];
      paintSummary(rows);
      tableHost.innerHTML = '';
      if (!rows.length) {
        tableHost.appendChild(empty({ icon: 'flag', title: 'No findings yet', desc: 'Promote a failed or potential checklist item to create one.' }));
        return;
      }
      tableHost.appendChild(dataTable(rows.map((f) => ({
        severity: f.severity,
        title: f.title,
        status: f.status || 'open',
        confidence: f.confidence ?? '—',
        source: f.source_check_id || '—',
        created_at: f.created_at,
      })), {
        columns: ['severity', 'title', 'status', 'confidence', 'source', 'created_at'],
        onRow: (row) => {
          const finding = rows.find((f) => f.title === row.title && f.severity === row.severity);
          if (finding) openFinding(finding, out, load);
        },
      }));
    }

    function paintSummary(rows) {
      summaryHost.innerHTML = '';
      const counts = Object.fromEntries(SEVERITIES.map((s) => [s, rows.filter((f) => String(f.severity).toLowerCase() === s).length]));
      const total = rows.length;
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('flag')), el('span.stat-label', { text: 'Total' })),
        el('div.stat-value', { text: String(total) }),
        el('div.stat-foot', { text: 'confirmed issues' }),
      ));
      const crit = counts.critical + counts.high;
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('alert')), el('span.stat-label', { text: 'Critical + high' })),
        el('div.stat-value', { text: String(crit) }),
        el('div.stat-foot', { text: `${counts.critical} critical · ${counts.high} high` }),
        el('div', { style: { marginTop: '6px' } }, el('div.meter.danger', {}, el('i', { style: { width: `${total ? (crit / total) * 100 : 0}%` } }))),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('activity')), el('span.stat-label', { text: 'Medium' })),
        el('div.stat-value', { text: String(counts.medium) }),
        el('div.stat-foot', { text: `${counts.low} low · ${counts.info} info` }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('check')), el('span.stat-label', { text: 'Awaiting retest' })),
        el('div.stat-value', { text: String(rows.filter((f) => (f.status || 'open') === 'open').length) }),
        el('div.stat-foot', { text: 'open findings' }),
      ));
    }

    load();
    page._onShow = load;
    return page;
  },
};

export function openFinding(finding, out, onSaved) {
  const retestStatus = selectField({ label: 'Retest outcome', options: [['open', 'Still open'], ['fixed', 'Fixed'], ['partially_fixed', 'Partially fixed'], ['risk_accepted', 'Risk accepted']], value: 'open' });
  const retestNotes = areaField({ label: 'Retest notes', rows: 3, placeholder: 'What changed since the original report…' });
  const retestHost = el('div.card-body.tight');

  const loadRetests = async () => {
    const rows = await invoke('list_retests', { findingId: finding.id }).catch(() => []);
    retestHost.innerHTML = '';
    if (!Array.isArray(rows) || !rows.length) {
      retestHost.appendChild(empty({ icon: 'clock', title: 'No retests recorded' }));
      return;
    }
    retestHost.appendChild(dataTable(rows, { columns: ['status', 'retested_by', 'notes', 'created_at'] }));
  };

  openDrawer({
    title: finding.title,
    sub: `${finding.severity} · ${finding.status || 'open'}${finding.source_check_id ? ` · from ${finding.source_check_id}` : ''}`,
    width: 'min(640px, 100vw)',
    body: [
      el('div.row', {}, sevBadge(finding.severity), badge(finding.status || 'open', 'accent'), finding.confidence ? badge(`confidence ${Math.round(finding.confidence * 100)}%`, 'info') : null,
        el('span.spacer'), el('span.faint', { style: { fontSize: '11px' }, text: timeAgo(finding.created_at) })),
      el('div', {}, el('span.field-label', { text: 'Description' }), el('p', { style: { fontSize: '12.5px', color: 'var(--text-2)', lineHeight: '1.6' }, text: finding.description || '—' })),
      finding.evidence && Object.keys(finding.evidence || {}).length
        ? el('div', {}, el('span.field-label', { text: 'Evidence' }), keyValueList(finding.evidence))
        : null,
      el('div.hr'),
      el('div', {}, el('span.field-label', { text: 'Retest history' }), retestHost),
      el('div.form-grid', {}, retestStatus, retestNotes),
    ],
    foot: [
      button({ label: 'Copy JSON', icon: 'copy', onClick: async () => { await copyText(JSON.stringify(finding, null, 2)); toast({ type: 'ok', title: 'Finding copied' }); } }),
      button({ label: 'Download', icon: 'download', onClick: () => download(`finding-${shortId(finding.id)}.json`, JSON.stringify(finding, null, 2), 'application/json') }),
      el('span.spacer'),
      button({
        label: 'Save retest', icon: 'check', variant: 'primary',
        onClick: async () => {
          await run(() => invoke('save_retest', {
            findingId: finding.id,
            projectId: store.projectId,
            status: retestStatus.value,
            notes: retestNotes.value || null,
            retestedBy: 'operator',
          }), out, { label: 'Save retest', success: 'Retest recorded' });
          loadRetests();
          onSaved?.();
        },
      }),
    ],
  });
  loadRetests();
}
