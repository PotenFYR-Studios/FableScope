import { invoke } from '../core/bridge.js';
import { store, csvList } from '../core/state.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, badge, empty, checkField, openDrawer, closeDrawer, toast } from '../core/ui.js';
import { pickFile } from './engagement.js';

const STRATEGIES = [
  ['wordlist', 'wordlist'], ['numeric', 'numeric'], ['boundary', 'boundary'], ['boolean', 'boolean'],
  ['type_juggle', 'type juggle'], ['case', 'case'], ['encoding', 'encoding'], ['path_traversal', 'traversal'], ['affix', 'affix'],
];

export default {
  id: 'recon',
  title: 'Recon & fuzzing',
  group: 'Offensive',
  icon: 'radar',
  subtitle: 'Scope-guarded probing, mutator-driven fuzzing, subdomain and cloud discovery, network discovery and triage.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Recon output', hint: 'Run a probe, scan or triage action' });

    page.appendChild(pageHeader({
      eyebrow: 'smart recon',
      title: 'Recon console',
      sub: 'Every request passes the scope guard. Baseline calibration suppresses soft-404 noise before results are scored and clustered.',
      actions: [
        button({ label: 'Saved results', icon: 'list', onClick: () => loadSaved() }),
        button({ label: 'Triage', icon: 'filter', onClick: () => act(() => invoke('triage_recon', { projectId: store.projectId }), 'Triage') }),
      ],
    }));

    /* ── fuzzing ─────────────────────────────────────────────────────── */
    const baseUrl = textField({ label: 'Base URL', placeholder: 'https://app.example.com', required: true, hint: 'Seed paths are appended to this URL.' });
    const words = areaField({ label: 'Seed words / paths', placeholder: 'admin\napi/internal\n.git/config', rows: 4, hint: 'One per line. Mutators expand each seed into a payload family.' });
    const strategies = strategyChips();
    const fuzzCard = card({
      title: 'Adaptive fuzzing', desc: 'Mutators + baseline delta + SimHash clustering', icon: 'zap', span: 'col-6', beam: true,
      body: el('div.card-body', {},
        baseUrl, el('div.form-grid', {}, words), strategies.node,
        el('div.btn-row', {},
          button({ label: 'Smart fuzz', icon: 'zap', variant: 'primary', shimmer: true, onClick: () => act(() => invoke('smart_fuzz', { projectId: store.projectId, baseUrl: baseUrl.value, words: csvList(words.value), strategies: strategies.selected(), allow: store.scope.allow, deny: store.scope.deny }), 'Smart fuzz') }),
          button({ label: 'Plain wordlist probe', icon: 'play', onClick: () => act(() => invoke('fuzz_probe', { projectId: store.projectId, baseUrl: baseUrl.value, words: csvList(words.value), wordlistPack: null, allow: store.scope.allow, deny: store.scope.deny }), 'Fuzz probe') }),
        ),
      ),
    });

    /* ── profile / guidance ──────────────────────────────────────────── */
    const guide = card({
      title: 'Scan profile', desc: 'How the recon engine reasons about this run', icon: 'cpu', span: 'col-6',
      body: el('div.card-body', {},
        el('div.rows', {},
          guideRow('Scope guard', store.scope.allow.length ? `${store.scope.allow.length} allow entries` : 'no scope — live runs rejected', store.scope.allow.length ? 'ok' : 'warn'),
          guideRow('Baseline calibration', 'soft-404 and wildcard responses normalised before scoring', 'info'),
          guideRow('Deduplication', 'SimHash response fingerprints, tuned per content type', 'info'),
          guideRow('Persistence', 'probe + triage rows written to the local store', 'ok'),
        ),
        el('p.faint', { style: { fontSize: '11px' }, text: 'Rate limits, jitter and backoff are applied in fs-http; cancellation stops in-flight work immediately.' }),
      ),
    });

    page.appendChild(el('div.bento', {}, fuzzCard, guide));

    /* ── discovery ───────────────────────────────────────────────────── */
    const root = textField({ label: 'Root domain', placeholder: 'example.com' });
    const prefixes = textField({ label: 'Extra prefixes', placeholder: 'jira, vault, jenkins', hint: 'Comma separated; permutations are generated on top.' });
    const probeSubs = checkField({ label: 'Resolve & probe candidates (sends DNS/HTTP)', checked: false });

    const subCard = card({
      title: 'Subdomain discovery', desc: 'Wordlist + permutation candidates, wildcard aware', icon: 'network', span: 'col-6',
      body: el('div.card-body', {},
        el('div.form-grid', {}, root, prefixes), probeSubs,
        el('div.btn-row', {},
          button({ label: 'Generate candidates', icon: 'list', onClick: () => act(() => invoke('subdomain_scan', { projectId: store.projectId, root: root.value, extraPrefixes: csvList(prefixes.value), known: [], probe: false, allow: store.scope.allow, deny: store.scope.deny }), 'Subdomain candidates') }),
          button({ label: 'Scan & probe', icon: 'radio', onClick: () => act(() => invoke('subdomain_scan', { projectId: store.projectId, root: root.value, extraPrefixes: csvList(prefixes.value), known: [], probe: true, allow: store.scope.allow, deny: store.scope.deny }), 'Subdomain scan') }),
        ),
      ),
    });

    const cloudNames = textField({ label: 'Cloud base names', placeholder: 'acme, acme-corp, acme-prod', hint: 'Read-only bucket / container existence checks.' });
    const cloudProbe = checkField({ label: 'Probe storage endpoints', checked: false });
    const cloudCard = card({
      title: 'Cloud exposure', desc: 'S3 / GCS / Azure / Spaces candidate mapping', icon: 'layers', span: 'col-6',
      body: el('div.card-body', {},
        cloudNames, cloudProbe,
        el('div.btn-row', {},
          button({ label: 'Enumerate candidates', icon: 'list', onClick: () => act(() => invoke('cloud_scan', { projectId: store.projectId, baseNames: csvList(cloudNames.value), probe: false, allow: store.scope.allow, deny: store.scope.deny }), 'Cloud candidates') }),
          button({ label: 'Probe exposure', icon: 'radio', onClick: () => act(() => invoke('cloud_scan', { projectId: store.projectId, baseNames: csvList(cloudNames.value), probe: true, allow: store.scope.allow, deny: store.scope.deny }), 'Cloud scan') }),
        ),
      ),
    });

    /* ── network ─────────────────────────────────────────────────────── */
    const netTargets = textField({ label: 'Targets', placeholder: '10.0.0.5, internal.example.com', hint: 'TCP connect scan with per-host rate limiting.' });
    const netOpts = areaField({ label: 'Scan options (JSON)', value: '{"ports":[22,80,443,445,3389],"concurrency":32}', rows: 3, hint: 'Optional — defaults are used when empty.' });
    const netCard = card({
      title: 'Network discovery', desc: 'Connect scan + banner probe, scope checked per target', icon: 'network', span: 'col-6',
      body: el('div.card-body', {}, netTargets, netOpts,
        el('div.btn-row', {},
          button({ label: 'Connect scan', icon: 'play', onClick: () => act(() => invoke('net_scan', { projectId: store.projectId, targets: csvList(netTargets.value), allow: store.scope.allow, deny: store.scope.deny, optionsJson: netOpts.value || null }), 'Network scan') }),
          button({ label: 'Import scanner output', icon: 'upload', onClick: () => importScan() }),
        ),
      ),
    });

    const triageGroup = selectField({ label: 'Group recon results by', options: [['status_class', 'Status class'], ['host', 'Host'], ['content_type', 'Content type'], ['status', 'Status code']], value: 'status_class' });
    const triageCard = card({
      title: 'Triage & ranking', desc: 'Cluster, group and score persisted recon rows', icon: 'filter', span: 'col-6',
      body: el('div.card-body', {}, triageGroup,
        el('div.btn-row', {},
          button({ label: 'Group results', icon: 'filter', onClick: () => act(() => invoke('query_recon', { projectId: store.projectId, filters: null, groupBy: triageGroup.value }), 'Group recon') }),
          button({ label: 'Rank findings', icon: 'activity', onClick: () => act(() => invoke('rank_project_findings', { projectId: store.projectId, weightsJson: null, limit: 50 }), 'Rank findings') }),
        ),
      ),
    });

    page.appendChild(el('div.bento', {}, subCard, cloudCard, netCard, triageCard));
    page.appendChild(savedCard());
    page.appendChild(out.node);

    const savedHost = page.querySelector('#savedRecon');

    async function loadSaved() {
      const rows = await invoke('list_recon_results', { projectId: store.projectId }).catch(() => []);
      savedHost.innerHTML = '';
      if (!Array.isArray(rows) || !rows.length) {
        savedHost.appendChild(empty({ icon: 'filter', title: 'No recon results stored', desc: 'Run a probe or fuzz action, then triage to persist scored rows.' }));
        return;
      }
      savedHost.appendChild(dataTable(rows, { onRow: (r) => out.set(r, 'recon row') }));
    }

    function savedCard() {
      return card({
        title: 'Stored recon results', desc: 'Persisted probes and their scores', icon: 'database', span: 'col-12',
        actions: button({ label: 'Reload', icon: 'refresh', size: 'sm', onClick: loadSaved }),
        body: el('div.card-body.tight', { id: 'savedRecon' }, empty({ icon: 'database', title: 'Not loaded', desc: 'Press reload to read persisted recon rows for this engagement.' })),
      });
    }

    async function act(fn, label) {
      const res = await run(fn, out, { label });
      if (res !== undefined) {
        loadSaved();
        page.dispatchEvent(new CustomEvent('fs:refresh', { bubbles: true }));
      }
    }

    function importScan() {
      const area = areaField({ label: 'Scanner output', placeholder: 'Nmap XML, masscan JSON, naabu output…', rows: 10 });
      const format = selectField({ label: 'Format', options: [['nmap_xml', 'Nmap XML'], ['masscan_json', 'Masscan JSON'], ['naabu', 'Naabu']], value: 'nmap_xml' });
      return importDrawer('Import scanner output', [format, area], () => invoke('net_import', { format: format.value, content: area.value }), out);
    }

    return page;
  },
};

function guideRow(title, sub, tone) {
  return el('div.row-item', { style: { padding: '8px 0' } },
    el('span.row-ico', {}, icon(tone === 'warn' ? 'alert' : tone === 'ok' ? 'check' : 'cpu')),
    el('div.row-main', {}, el('span.row-title', { text: title }), el('span.row-sub', { text: sub })),
    el('div.row-right', {}, badge(tone === 'warn' ? 'attention' : tone === 'ok' ? 'ready' : 'on', tone === 'warn' ? 'warn' : tone === 'ok' ? 'ok' : 'info')),
  );
}

function strategyChips() {
  const selected = new Set(['wordlist', 'case', 'affix']);
  const wrap = el('div.field',
    el('span.field-label', { text: 'Mutator strategies' }),
    el('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '6px' } },
      ...STRATEGIES.map(([value, label]) => {
        const chip = el('button', {
          type: 'button',
          class: `badge ${selected.has(value) ? 'accent' : ''}`,
          style: { cursor: 'pointer', height: '22px', padding: '0 9px' },
          text: label,
        });
        chip.onclick = () => {
          if (selected.has(value)) { selected.delete(value); chip.classList.remove('accent'); }
          else { selected.add(value); chip.classList.add('accent'); }
        };
        return chip;
      }),
    ),
    el('span.field-hint', { text: 'Leave everything off to use the default strategy set.' }),
  );
  return { node: wrap, selected: () => (selected.size ? Array.from(selected) : null) };
}

export function importDrawer(title, fields, runFn, out) {
  const host = el('div.form-stack', {}, ...fields);
  return openDrawer({
    title,
    sub: 'Paste the tool output or load a file.',
    body: host,
    width: 'min(720px, 100vw)',
    foot: [
      button({ label: 'Load file', icon: 'upload', onClick: () => pickFile((text) => { const area = host.querySelector('textarea'); if (area) area.value = text; }) }),
      el('span.spacer'),
      button({ label: 'Cancel', onClick: closeDrawer }),
      button({
        label: 'Import', icon: 'upload', variant: 'primary',
        onClick: async () => {
          const res = await run(runFn, out, { label: 'Import', success: 'Import complete' });
          if (res !== undefined) closeDrawer();
        },
      }),
    ],
  });
}
