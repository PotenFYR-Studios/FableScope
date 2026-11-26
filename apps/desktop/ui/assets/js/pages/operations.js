import { invoke } from '../core/bridge.js';
import { store, csvList } from '../core/state.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge, checkField, toast } from '../core/ui.js';

const TABS = [
  ['jobs', 'Jobs & bus', 'activity'],
  ['ai', 'AI assistant', 'sparkles'],
  ['api', 'API & integrations', 'network'],
  ['knowledge', 'Knowledge & ML', 'layers'],
  ['plugins', 'Plugins & secrets', 'key'],
  ['hardening', 'Hardening & DB', 'shield'],
];

export default {
  id: 'operations',
  title: 'Platform',
  group: 'Operate',
  icon: 'cpu',
  subtitle: 'Job bus, scoped AI, local management API, integrations, knowledge feeds, plugins, secrets and hardening.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Platform output', hint: 'Results from the selected platform service' });

    page.appendChild(pageHeader({
      eyebrow: 'operate',
      title: 'Platform services',
      sub: 'Everything here is operator-controlled: the bus is local, AI defaults to offline, the API binds to loopback and plugins are verified before a load plan is produced.',
    }));

    const body = el('div');
    page.appendChild(body);
    page.appendChild(out.node);

    const SECTIONS = {
      jobs: () => jobsSection(act, out),
      ai: () => aiSection(act),
      api: () => apiSection(act),
      knowledge: () => knowledgeSection(act),
      plugins: () => pluginsSection(act),
      hardening: () => hardeningSection(act),
    };

    const tabsBar = el('div.tabs');
    let current = 'jobs';
    const paint = () => {
      tabsBar.innerHTML = '';
      for (const [id, label, ico] of TABS) {
        const btn = el('button', { type: 'button', class: `tab ${current === id ? 'on' : ''}` }, icon(ico), el('span', { style: { marginLeft: '6px' }, text: label }));
        btn.onclick = () => { current = id; paint(); };
        tabsBar.appendChild(btn);
      }
      body.innerHTML = '';
      const section = SECTIONS[current];
      if (!section) { body.appendChild(empty({ icon: 'alert', title: 'Section unavailable' })); return; }
      body.appendChild(section());
    };

    page.insertBefore(tabsBar, body);
    paint();

    async function act(fn, label, after) {
      const res = await run(fn, out, { label });
      if (res !== undefined && after) after(res);
      return res;
    }

    return page;
  },
};

/* ── jobs & bus ──────────────────────────────────────────────────────── */
function jobsSection(act, out) {
  const metrics = el('div.grid-4');
  invoke('bus_metrics').then((m) => {
    const entries = [['Published', m.published ?? 0, 'activity'], ['Dropped', m.dropped ?? 0, 'alert'], ['Subscribers', m.subscribers ?? 0, 'users'], ['Queue depth', m.queue_depth ?? m.pending ?? 0, 'layers']];
    for (const [label, value, ico] of entries) {
      metrics.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon(ico)), el('span.stat-label', { text: label })),
        el('div.stat-value', { text: String(value) }),
      ));
    }
  }).catch(() => {});

  const jobId = textField({ label: 'Job id', placeholder: 'uuid of a bus job' });
  const kind = textField({ label: 'Kind', value: 'manual' });
  const module = textField({ label: 'Module', placeholder: 'recon' });
  const percent = textField({ label: 'Progress %', value: '50', type: 'number', min: '0' });
  const payload = areaField({ label: 'Payload (JSON)', value: '{}', rows: 3 });

  const jobsHost = el('div.card-body.tight');
  const jobsCard = card({
    title: 'Bus jobs', desc: 'Create, drive and cancel tracked work', icon: 'activity', span: 'col-7',
    actions: [button({ label: 'Refresh', icon: 'refresh', size: 'sm', onClick: refreshJobs }), button({ label: 'Metrics', icon: 'cpu', size: 'sm', onClick: () => act(() => invoke('bus_metrics'), 'Metrics') })],
    body: jobsHost,
  });
  jobsHost.appendChild(empty({ icon: 'activity', title: 'No jobs loaded', desc: 'Press refresh to list bus jobs.' }));

  const control = card({
    title: 'Job controls', desc: 'Explicit state transitions, all audited', icon: 'terminal', span: 'col-5',
    body: el('div.card-body', {},
      jobId,
      el('div.btn-row', {},
        button({ label: 'Start', icon: 'play', onClick: () => act(() => invoke('bus_job_start', { jobId: jobId.value }), 'Start job', refreshJobs) }),
        button({ label: 'Progress', icon: 'activity', onClick: () => act(() => invoke('bus_job_progress', { jobId: jobId.value, percent: Number(percent.value) || 50, message: null }), 'Progress', refreshJobs) }),
        button({ label: 'Complete', icon: 'check', onClick: () => act(() => invoke('bus_job_complete', { jobId: jobId.value, resultJson: payload.value || '{}' }), 'Complete job', refreshJobs) }),
        button({ label: 'Fail', icon: 'alert', onClick: () => act(() => invoke('bus_job_fail', { jobId: jobId.value, error: 'operator marked failure' }), 'Fail job', refreshJobs) }),
        button({ label: 'Cancel', icon: 'x', variant: 'danger', onClick: () => act(() => invoke('bus_job_cancel', { jobId: jobId.value }), 'Cancel job', refreshJobs) }),
      ),
      el('div.hr'),
      el('div.form-grid', {}, kind, module, percent),
      el('div.btn-row', {},
        button({
          label: 'Create bus job', icon: 'plus', variant: 'primary',
          onClick: async () => {
            const res = await act(() => invoke('bus_create_job', { projectId: store.projectId || '', kind: kind.value, module: module.value || null }), 'Create job', refreshJobs);
            if (res?.id) jobId.value = res.id;
          },
        }),
        button({
          label: 'Create ledger job', icon: 'database',
          onClick: () => act(() => invoke('create_job', { projectId: store.projectId, kind: kind.value }), 'Create ledger job', () => act(() => invoke('list_jobs', { projectId: store.projectId }), 'Jobs')),
        }),
      ),
    ),
  });

  const emitCard = card({
    title: 'Event stream', desc: 'Emit a domain event or inspect the live tail', icon: 'radio', span: 'col-12',
    actions: [button({ label: 'Bus events', icon: 'list', size: 'sm', onClick: () => act(() => invoke('bus_events', { projectId: store.projectId, jobId: jobId.value || null, kind: null }), 'Bus events') }), button({ label: 'Stored events', icon: 'database', size: 'sm', onClick: () => act(() => invoke('list_events', { projectId: store.projectId, jobId: null, kind: null, limit: 200 }), 'Stored events') })],
    body: el('div.card-body', {},
      el('div.form-grid', {}, module, payload),
      el('div.btn-row', {}, button({
        label: 'Emit event', icon: 'zap', variant: 'primary',
        onClick: () => act(() => invoke('emit_event', { projectId: store.projectId, jobId: jobId.value || null, module: module.value || 'ui', kind: 'manual.event', payloadJson: payload.value || '{}' }), 'Emit event'),
      })),
    ),
  });

  async function refreshJobs() {
    const jobs = await invoke('bus_jobs').catch(() => []);
    jobsHost.innerHTML = '';
    if (!Array.isArray(jobs) || !jobs.length) {
      jobsHost.appendChild(empty({ icon: 'activity', title: 'No bus jobs', desc: 'Create one to track long-running work with progress and cancellation.' }));
      return;
    }
    jobsHost.appendChild(dataTable(jobs, { onRow: (r) => { jobId.value = r.id || r.job_id || ''; out.set(r, 'job'); } }));
  }

  refreshJobs();
  return el('div.stack', {}, metrics, el('div.bento', {}, jobsCard, control), emitCard);
}

/* ── AI ──────────────────────────────────────────────────────────────── */
function aiSection(act) {
  const prompt = areaField({ label: 'Prompt', placeholder: 'Summarise the authentication findings and propose a retest plan.', rows: 5 });
  const agent = textField({ label: 'Agent', value: 'project', hint: 'Agent scope limits what context is visible.' });
  const feature = textField({ label: 'Feature', placeholder: 'triage', hint: 'Optional label used for budget accounting.' });
  const egress = checkField({ label: 'Allow remote egress for this request', checked: false });
  const hosts = textField({ label: 'Allowed hosts', placeholder: 'api.openai.com, api.anthropic.com', hint: 'Required when egress is enabled — anything else is refused.' });
  const context = areaField({ label: 'Context (JSON)', value: '{}', rows: 5 });

  return el('div.bento', {},
    card({
      title: 'Scoped completion', desc: 'Redaction, budget and audit are applied by the AI runtime', icon: 'sparkles', span: 'col-7', beam: true,
      body: el('div.card-body', {}, prompt, el('div.form-grid', {}, agent, feature), context,
        egress, hosts,
        el('div.btn-row', {},
          button({
            label: 'Complete (scoped)', icon: 'sparkles', variant: 'primary', shimmer: true,
            onClick: () => act(() => invoke('ai_complete_scoped', {
              prompt: prompt.value,
              agent: agent.value || 'project',
              projectId: store.projectId,
              feature: feature.value || null,
              egressAllowed: egress.value,
              allowedHosts: csvList(hosts.value),
              contextJson: context.value || '{}',
            }), 'AI completion'),
          }),
          button({ label: 'Simple complete', icon: 'zap', onClick: () => act(() => invoke('ai_complete', { prompt: prompt.value, agent: agent.value || 'project' }), 'AI completion') }),
        ),
      ),
    }),
    card({
      title: 'Guardrails', desc: 'What leaves the machine, and when', icon: 'shield', span: 'col-5',
      body: el('div.card-body', {},
        ...AI_RULES.map(([t, d]) => el('div.row-item', { style: { padding: '8px 0' } },
          el('span.row-ico', {}, icon('lock')),
          el('div.row-main', {}, el('span.row-title', { text: t }), el('span.row-sub', { text: d })),
        )),
        el('div.row', { style: { marginTop: '8px' } }, badge('offline by default', 'ok'), badge('host allow-list', 'info'), badge('audited', 'accent')),
      ),
    }),
  );
}

const AI_RULES = [
  ['Local first', 'The default provider is local-compatible; no request leaves the machine.'],
  ['Explicit egress', 'Remote providers require per-request opt-in plus a host allow-list.'],
  ['Redaction', 'Secrets, cookies, tokens and hashes are redacted before any prompt is built.'],
  ['Budgeted', 'Token and call budgets are enforced per agent and per feature.'],
];

/* ── API & integrations ──────────────────────────────────────────────── */
function apiSection(act) {
  const bind = textField({ label: 'Bind address', value: '127.0.0.1:4317', hint: 'Loopback by default. Remote binding must be explicit.' });
  const token = textField({ label: 'Bearer token', value: 'local-dev-token', mono: true });
  const allowRemote = checkField({ label: 'Allow non-loopback binding', checked: false });

  const method = selectField({ label: 'Method', options: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], value: 'GET' });
  const path = textField({ label: 'Path', value: '/health' });
  const auth = textField({ label: 'Authorization header', value: 'Bearer local-dev-token' });
  const body = areaField({ label: 'Body (JSON)', rows: 3 });

  const serverCard = card({
    title: 'Management API', desc: 'Local authenticated surface over the same service layer', icon: 'network', span: 'col-7',
    body: el('div.card-body', {},
      el('div.form-grid', {}, bind, token), allowRemote,
      el('div.btn-row', {},
        button({ label: 'Start server', icon: 'play', variant: 'primary', onClick: () => act(() => invoke('api_server_start', { bind: bind.value, token: token.value, allowRemote: allowRemote.value }), 'API start') }),
        button({ label: 'Stop server', icon: 'x', variant: 'danger', onClick: () => act(() => invoke('api_server_stop'), 'API stop') }),
      ),
      el('div.hr'),
      el('div.form-grid', {}, method, path), auth, body,
      button({ label: 'Route a request', icon: 'terminal', block: true, onClick: () => act(() => invoke('api_route_demo', { method: method.value, path: path.value, authorization: auth.value || null, bodyJson: body.value || null }), 'API route') }),
    ),
  });

  const webhookTarget = areaField({ label: 'Webhook target (JSON)', value: '{"url":"https://hooks.example.com/fablescope","secret":"s3cr3t","events":["job_completed"]}', rows: 4 });
  const webhookPayload = areaField({ label: 'Payload (JSON)', value: '{"job_id":"demo","status":"completed"}', rows: 3 });
  const integrationsCard = card({
    title: 'Integrations', desc: 'Signed webhooks, tracker previews and delivery review', icon: 'zap', span: 'col-5',
    body: el('div.card-body', {}, webhookTarget, webhookPayload,
      el('div.btn-row', {},
        button({ label: 'Webhook dry run', icon: 'zap', onClick: () => act(() => invoke('webhook_dry_run', { targetJson: webhookTarget.value, eventJson: '"job_completed"', payloadJson: webhookPayload.value }), 'Webhook dry run') }),
        button({ label: 'Delivery review', icon: 'clock', onClick: () => act(() => invoke('delivery_review', { inputJson: webhookPayload.value || '{}' }), 'Delivery review') }),
      ),
      el('div.btn-row', {},
        button({ label: 'Tracker preview', icon: 'list', onClick: () => act(() => invoke('tracker_preview', { configJson: '{"kind":"jira","project":"SEC"}', findingJson: webhookPayload.value || '{}' }), 'Tracker preview') }),
      ),
    ),
  });

  return el('div.bento', {}, serverCard, integrationsCard);
}

/* ── knowledge & ml ──────────────────────────────────────────────────── */
function knowledgeSection(act) {
  const sources = areaField({ label: 'Update sources (JSON)', value: '[\n  {"id":"owasp-wstg","url":"https://owasp.org/www-project-web-security-testing-guide/","channel":"stable"}\n]', rows: 5 });
  const packContent = areaField({ label: 'Knowledge pack', placeholder: 'Markdown or JSON pack content', rows: 6 });
  const license = textField({ label: 'Licence', value: 'CC-BY-4.0' });
  const observation = areaField({ label: 'Observation (JSON)', value: '{"status":200,"length":1420,"time_ms":180}', rows: 4 });
  const baseline = areaField({ label: 'Baseline (JSON array)', value: '[{"status":200,"length":1380,"time_ms":160},{"status":404,"length":512,"time_ms":90}]', rows: 4 });

  return el('div.bento', {},
    card({
      title: 'Knowledge updates', desc: 'Hash-staged packs with injection and licence scanning', icon: 'layers', span: 'col-7',
      body: el('div.card-body', {}, sources,
        el('div.btn-row', {}, button({ label: 'Plan updates', icon: 'refresh', onClick: () => act(() => invoke('intel_plan_updates', { sourcesJson: sources.value, nowJson: null, policyJson: null }), 'Plan updates') })),
        el('div.hr'),
        packContent, el('div.form-grid', {}, license),
        button({ label: 'Scan pack', icon: 'shield', block: true, onClick: () => act(() => invoke('intel_scan_pack', { content: packContent.value, license: license.value }), 'Scan pack') }),
      ),
    }),
    card({
      title: 'Anomaly scoring', desc: 'Local ML over response observations', icon: 'activity', span: 'col-5',
      body: el('div.card-body', {}, observation, baseline,
        button({ label: 'Score observation', icon: 'activity', variant: 'primary', block: true, onClick: () => act(() => invoke('ml_anomaly_score', { observationJson: observation.value, baselineJson: baseline.value }), 'Anomaly score') }),
      ),
    }),
  );
}

/* ── plugins & secrets ───────────────────────────────────────────────── */
function pluginsSection(act) {
  const manifest = areaField({ label: 'Plugin manifest (JSON)', value: '{"id":"com.example.plugin","name":"Example","version":"1.0.0","capabilities":["report.export"],"signature":"…"}', rows: 6 });
  const pluginHost = el('div.card-body.tight');

  const secrets = areaField({
    label: 'Secret request (JSON)',
    value: '{"action":"set","passphrase":"local-passphrase","label":"api-token","value":"…"}',
    rows: 5,
    hint: 'Actions: set · get · list · delete · audit. Values are encrypted with the passphrase.',
  });
  const secretId = textField({ label: 'Secret id', placeholder: 'uuid' });

  const loadPlugins = async () => {
    const rows = await invoke('list_plugins').catch(() => []);
    pluginHost.innerHTML = '';
    if (!Array.isArray(rows) || !rows.length) {
      pluginHost.appendChild(empty({ icon: 'key', title: 'No plugins registered' }));
      return;
    }
    pluginHost.appendChild(dataTable(rows, { onRow: (r) => act(async () => r, 'Plugin') }));
  };

  const pluginsCard = card({
    title: 'Plugin registry', desc: 'Signed manifests, capability negotiation, load plans', icon: 'key', span: 'col-7',
    actions: button({ label: 'List', icon: 'list', size: 'sm', onClick: loadPlugins }),
    body: el('div.card-body', {}, manifest,
      el('div.btn-row', {},
        button({ label: 'Register', icon: 'plus', onClick: () => act(() => invoke('register_plugin', { manifestJson: manifest.value }), 'Register plugin', loadPlugins) }),
        button({ label: 'Verify signature', icon: 'shield', onClick: () => act(() => invoke('plugin_verify', { inputJson: manifest.value }), 'Verify plugin') }),
        button({ label: 'Load plan', icon: 'cpu', onClick: () => act(() => invoke('plugin_plan', { inputJson: manifest.value }), 'Plugin plan') }),
      ),
      pluginHost,
    ),
  });

  const secretsCard = card({
    title: 'Secret store', desc: 'Encrypted at rest, redacted on read, audited on access', icon: 'lock', span: 'col-5',
    body: el('div.card-body', {}, secrets, secretId,
      el('div.btn-row', {},
        ...['set', 'get', 'list', 'delete', 'audit'].map((action) => button({
          label: action === 'set' ? 'Store' : action === 'get' ? 'Exists' : action[0].toUpperCase() + action.slice(1),
          icon: action === 'delete' ? 'trash' : action === 'list' ? 'list' : action === 'audit' ? 'activity' : 'key',
          size: 'sm',
          variant: action === 'set' ? 'primary' : action === 'delete' ? 'danger' : '',
          onClick: () => {
            let payload;
            try { payload = JSON.parse(secrets.value || '{}'); } catch (e) { toast({ type: 'err', title: 'Invalid JSON', msg: e.message }); return; }
            const req = { ...payload, action };
            if (secretId.value) req.id = secretId.value;
            act(() => invoke('secret_store', { inputJson: JSON.stringify(req) }), `Secret ${action}`);
          },
        })),
      ),
      el('div.hr'),
      el('div.row', {}, button({ label: 'Broker demo', icon: 'network', size: 'sm', onClick: () => act(() => invoke('broker_demo', { inputJson: '{"workers":3,"jobs":6}' }), 'Broker demo') })),
    ),
  });

  loadPlugins();
  return el('div.bento', {}, pluginsCard, secretsCard);
}

/* ── hardening & db ──────────────────────────────────────────────────── */
function hardeningSection(act) {
  const fuzz = areaField({ label: 'Seeded fuzz config (JSON)', value: '{"seed":7,"cases":64}', rows: 3 });
  const installer = areaField({ label: 'Installer artifact (JSON)', value: '{"name":"FableScope-setup.exe","sha256":"…","size":48213200}', rows: 4 });
  const db = areaField({ label: 'Database connection plan (JSON)', value: '{"engine":"postgres","host":"db.internal","port":5432,"database":"fablescope","user":"scanner"}', rows: 4 });

  return el('div.bento', {},
    card({
      title: 'Seeded fuzz checks', desc: 'No-panic corpus runs over parsers and mutators', icon: 'shield', span: 'col-4',
      body: el('div.card-body', {}, fuzz,
        button({ label: 'Run checks', icon: 'play', variant: 'primary', block: true, onClick: () => act(() => invoke('hardening_fuzz', { inputJson: fuzz.value }), 'Hardening fuzz') }),
      ),
    }),
    card({
      title: 'Installer verification', desc: 'Hash and signature expectations for releases', icon: 'download', span: 'col-4',
      body: el('div.card-body', {}, installer,
        button({ label: 'Check installer', icon: 'shield', block: true, onClick: () => act(() => invoke('installer_check', { inputJson: installer.value }), 'Installer check') }),
      ),
    }),
    card({
      title: 'External database plan', desc: 'Postgres / MySQL connection planning — never connects', icon: 'database', span: 'col-4',
      body: el('div.card-body', {}, db,
        button({ label: 'Build plan', icon: 'terminal', block: true, onClick: () => act(() => invoke('db_plan', { inputJson: db.value }), 'DB plan') }),
      ),
    }),
  );
}
