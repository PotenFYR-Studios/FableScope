import { invoke } from '../core/bridge.js';
import { el, icon, shortId } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, dataTable, run, resultPanel, empty, badge, checkField, openDrawer, closeDrawer, toast, selectField } from '../core/ui.js';

export default {
  id: 'redteam',
  title: 'Red team',
  group: 'Specialist',
  icon: 'crosshair',
  subtitle: 'MITRE ATT&CK emulation planning and operator-authored browser flows, with detection mapping.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Red team output', hint: 'Build an emulation plan or plan a browser flow' });

    page.appendChild(pageHeader({
      eyebrow: 'specialist · planning',
      title: 'Adversary emulation',
      sub: 'Pick techniques from the curated ATT&CK catalog, define the objective, and FableScope produces a sequenced, evidence-mapped plan. Execution stays with your tooling.',
      actions: [button({ label: 'ATT&CK catalog', icon: 'list', onClick: loadCatalog })],
    }));

    /* technique picker -------------------------------------------------- */
    const catalogHost = el('div.card-body.tight');
    const selected = new Map();
    const selectionChips = el('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '6px' } }, el('span.faint', { style: { fontSize: '11px' }, text: 'No techniques selected' }));
    const paintSelection = () => {
      selectionChips.innerHTML = '';
      if (!selected.size) {
        selectionChips.appendChild(el('span.faint', { style: { fontSize: '11px' }, text: 'No techniques selected — click rows in the catalog to add.' }));
        return;
      }
      for (const [id, name] of selected) {
        const chip = el('button', { type: 'button', class: 'badge accent', style: { cursor: 'pointer', height: '22px' }, text: `${id} · ${name}` });
        chip.onclick = () => { selected.delete(id); paintSelection(); };
        selectionChips.appendChild(chip);
      }
    };

    const catalogCard = card({
      title: 'ATT&CK technique catalog', desc: 'Curated subset with emulation guidance', icon: 'crosshair', span: 'col-7',
      actions: button({ label: 'Load', icon: 'refresh', size: 'sm', onClick: loadCatalog }),
      body: catalogHost,
    });
    catalogHost.appendChild(empty({ icon: 'list', title: 'Catalog not loaded', desc: 'Press load to pull the curated technique list.' }));

    /* plan form --------------------------------------------------------- */
    const name = textField({ label: 'Operation name', value: 'emulation-01' });
    const objective = areaField({ label: 'Objective', value: 'Validate detection coverage for credential access and lateral movement.', rows: 3 });
    const authorized = checkField({ label: 'Engagement is authorized for emulation', checked: false });
    const planCard = card({
      title: 'Emulation plan', desc: 'Sequenced techniques with expected evidence', icon: 'shield', span: 'col-5', beam: true,
      body: el('div.card-body', {},
        name, objective, selectionChips, authorized,
        button({
          label: 'Build plan', icon: 'play', variant: 'primary', shimmer: true, block: true,
          onClick: () => {
            if (!selected.size) { toast({ type: 'err', title: 'Pick at least one technique' }); return; }
            if (!authorized.value) { toast({ type: 'err', title: 'Authorization required' }); return; }
            act(() => invoke('redteam_build_plan', { name: name.value, techniqueIds: Array.from(selected.keys()), objective: objective.value, authorized: true }), 'Emulation plan');
          },
        }),
      ),
    });

    page.appendChild(el('div.bento', {}, catalogCard, planCard));

    /* browser flows ----------------------------------------------------- */
    const flow = areaField({
      label: 'Operator-authored flow (JSON)',
      value: `{
  "name": "login-and-profile",
  "base_url": "https://app.example.com",
  "steps": [
    { "action": "goto", "target": "/login" },
    { "action": "fill", "selector": "#email", "value": "{{user}}" },
    { "action": "fill", "selector": "#password", "value": "{{secret:login}}" },
    { "action": "click", "selector": "button[type=submit]" },
    { "action": "assert", "target": "/dashboard" }
  ]
}`,
      rows: 12,
      hint: 'Planning only — replay produces an execution plan, no browser is driven.',
    });
    const flowCard = card({
      title: 'Browser flow planning', desc: 'Record intent, redact secrets, validate scope', icon: 'terminal', span: 'col-7',
      body: el('div.card-body', {}, flow,
        el('div.btn-row', {},
          button({ label: 'Plan flow', icon: 'shield', onClick: () => act(() => invoke('browser_plan_flow', { flowJson: flow.value, engineStatus: null }), 'Flow plan') }),
          button({ label: 'Replay plan', icon: 'play', variant: 'primary', onClick: () => act(() => invoke('browser_replay_plan', { planJson: flow.value }), 'Replay plan') }),
        ),
      ),
    });

    const engine = card({
      title: 'Engine status', desc: 'Browser automation is planning-only in this build', icon: 'cpu', span: 'col-5',
      body: el('div.card-body', {},
        ...boundaries().map(([t, d]) => el('div.row-item', { style: { padding: '8px 0' } },
          el('span.row-ico', {}, icon('lock')),
          el('div.row-main', {}, el('span.row-title', { text: t }), el('span.row-sub', { text: d })),
        )),
      ),
    });

    page.appendChild(el('div.bento', {}, flowCard, engine));
    page.appendChild(out.node);

    async function act(fn, label) {
      return run(fn, out, { label });
    }

    async function loadCatalog() {
      const rows = await invoke('redteam_catalog').catch(() => []);
      catalogHost.innerHTML = '';
      if (!Array.isArray(rows) || !rows.length) {
        catalogHost.appendChild(empty({ icon: 'list', title: 'Catalog unavailable' }));
        return;
      }
      catalogHost.appendChild(dataTable(rows, {
        columns: ['id', 'name', 'tactic', 'platform', 'detection'],
        onRow: (row) => {
          const id = row.id || row.technique_id;
          if (!id) return;
          if (selected.has(id)) selected.delete(id); else selected.set(id, row.name || id);
          paintSelection();
          out.set(row, 'technique');
        },
      }));
    }

    loadCatalog();
    return page;
  },
};

function boundaries() {
  return [
    ['No C2 execution', 'Beaconing, listeners and implants are out of scope for the desktop app.'],
    ['No browser driver', 'Flows are validated and redacted, then handed to your automation stack.'],
    ['Explicit authorization', 'Plans are only generated with the operator attestation ticked.'],
  ];
}
