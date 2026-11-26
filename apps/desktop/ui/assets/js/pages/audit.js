import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon, timeAgo, shortId, download, titleCase } from '../core/dom.js';
import { pageHeader, card, button, selectField, textField, dataTable, run, resultPanel, empty, badge, openDrawer } from '../core/ui.js';

const SOURCES = [
  ['audit', 'Audit log', 'audit', 'Every state-changing action, append-only'],
  ['events', 'Stored events', 'activity', 'Bus events persisted to SQLite'],
  ['tool_runs', 'Tool runs', 'terminal', 'External process invocations and output'],
  ['authorizations', 'Authorizations', 'shield', 'Scope attestations and revocations'],
];

export default {
  id: 'audit',
  title: 'Audit trail',
  group: 'Operate',
  icon: 'shield',
  subtitle: 'One ledger view over audit records, bus events, tool runs and authorization history.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Ledger output', hint: 'Select a ledger to inspect' });

    page.appendChild(pageHeader({
      eyebrow: 'compliance',
      title: 'Audit trail',
      sub: 'Reports are only as defensible as their provenance. Every action in FableScope writes a record you can export and hand to a client.',
      actions: [button({ label: 'Export ledger', icon: 'download', onClick: exportLedger })],
    }));

    const kind = selectField({ label: 'Ledger', options: SOURCES.map(([id, label]) => [id, label]), value: 'audit' });
    const filter = textField({ label: 'Filter', placeholder: 'kind contains…', hint: 'Case-insensitive substring match on the rendered row.' });
    const limit = textField({ label: 'Limit', value: '200', type: 'number', min: '1' });

    const host = el('div.card-body.tight');
    let rows = [];

    const options = el('div.bento');
    for (const [id, label, ico, desc] of SOURCES) {
      options.appendChild(el('button.card', {
        type: 'button',
        class: 'spot col-3',
        style: { textAlign: 'left', cursor: 'pointer', background: 'var(--surface)' },
        onclick: () => { kind.value = id; load(); },
      },
      el('div.card-body', { style: { gap: '6px' } },
        el('div.row', {}, el('span.row-ico', {}, icon(ico)), el('div.card-title', { text: label })),
        el('div.card-desc', { text: desc }),
      )));
    }
    page.appendChild(options);

    page.appendChild(card({
      title: 'Ledger records', desc: 'Newest first — click a row for the full payload', icon: 'list', span: 'col-12',
      actions: [
        button({ label: 'Load', icon: 'refresh', size: 'sm', onClick: load }),
      ],
      body: el('div.card-body', {},
        el('div.form-grid', {}, kind, filter, limit),
        el('div.btn-row', {}, button({ label: 'Apply filter', icon: 'filter', size: 'sm', onClick: load }), button({ label: 'Export JSON', icon: 'download', size: 'sm', onClick: exportLedger })),
        host,
      ),
    }));

    page.appendChild(out.node);

    async function load() {
      host.innerHTML = '';
      host.appendChild(el('div', { style: { padding: '13px' } }, el('div.skel', { style: { height: '13px', width: '60%' } })));
      try {
        let data;
        if (kind.value === 'audit') data = await invoke('list_audit');
        else if (kind.value === 'events') data = await invoke('list_events', { projectId: store.projectId, jobId: null, kind: null, limit: Number(limit.value) || 200 });
        else if (kind.value === 'tool_runs') data = await invoke('list_tool_runs');
        else data = await invoke('list_authorizations', { projectId: store.projectId }).catch(() => []);
        rows = Array.isArray(data) ? data : [];
        const q = filter.value.trim().toLowerCase();
        const shown = (q ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q)) : rows).slice(0, Number(limit.value) || 200);
        host.innerHTML = '';
        if (!shown.length) {
          host.appendChild(empty({ icon: 'shield', title: 'No records', desc: q ? 'Nothing matches that filter.' : 'This ledger is empty for the current engagement.' }));
          return;
        }
        host.appendChild(dataTable(shown, { onRow: (r) => openDrawer({ title: 'Ledger record', sub: `${kind.value} · ${shortId(r.id || r.finding_id || '')}`, body: el('pre.code', { text: JSON.stringify(r, null, 2) }) }) }));
      } catch (err) {
        host.innerHTML = '';
        host.appendChild(empty({ icon: 'alert', title: 'Could not read ledger', desc: err.message }));
      }
    }

    function exportLedger() {
      if (!rows.length) return;
      download(`fablescope-${kind.value}-${Date.now()}.json`, JSON.stringify(rows, null, 2), 'application/json');
    }

    load();
    page._onShow = load;
    return page;
  },
};
