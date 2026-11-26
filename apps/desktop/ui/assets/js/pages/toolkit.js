import { invoke } from '../core/bridge.js';
import { store, csvList } from '../core/state.js';
import { el, icon, copyText, download } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge, checkField, toast, openDrawer, closeDrawer } from '../core/ui.js';

const RUN_AUTH = '{"tier":"high","authorized":true,"reason":"authorized lab test","actor":"operator"}';

export default {
  id: 'toolkit',
  title: 'Toolkit',
  group: 'Offensive',
  icon: 'tool',
  subtitle: 'Password generation, hash identification, encoders, credential-audit command building and managed external tools.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Toolkit output', hint: 'Generators, decoders and tool operations report here' });

    page.appendChild(pageHeader({
      eyebrow: 'utilities',
      title: 'Operator toolkit',
      sub: 'Runs locally with a CSPRNG. External tools are provisioned into a managed directory and only execute with an explicit, audited run authorization.',
      actions: [
        button({ label: 'Detect installed tools', icon: 'cpu', onClick: () => act(() => invoke('list_tools'), 'Tool detection', paintTools) }),
        button({ label: 'Tool runs', icon: 'clock', onClick: () => act(() => invoke('list_tool_runs'), 'Tool runs') }),
      ],
    }));

    /* ── passwords ───────────────────────────────────────────────────── */
    const pwLength = textField({ label: 'Length', value: '20', type: 'number', min: '8' });
    const pwCount = textField({ label: 'Count', value: '10', type: 'number', min: '1' });
    const pwExclude = textField({ label: 'Exclude characters', placeholder: 'O0l1I' });
    const pwClasses = el('div.row.wrap', {},
      checkField({ label: 'a-z', checked: true }),
      checkField({ label: 'A-Z', checked: true }),
      checkField({ label: '0-9', checked: true }),
      checkField({ label: 'Symbols', checked: true }),
    );
    const pwCard = card({
      title: 'Password generator', desc: 'CSPRNG, policy enforced, entropy reported', icon: 'key', span: 'col-7', beam: true,
      body: el('div.card-body', {},
        el('div.form-grid', {}, pwLength, pwCount, pwExclude),
        pwClasses,
        el('div.btn-row', {},
          button({
            label: 'Generate', icon: 'sparkles', variant: 'primary', shimmer: true,
            onClick: () => act(() => invoke('generate_passwords', {
              policyJson: JSON.stringify({
                length: Number(pwLength.value) || 16,
                lower: pwClasses.children[0].input.checked,
                upper: pwClasses.children[1].input.checked,
                digits: pwClasses.children[2].input.checked,
                symbols: pwClasses.children[3].input.checked,
                exclude: pwExclude.value,
              }),
              count: Number(pwCount.value) || 10,
            }), 'Password generation'),
          }),
          button({
            label: 'Copy list', icon: 'copy',
            onClick: async () => {
              const res = out.data;
              const list = Array.isArray(res) ? res : res?.passwords || [];
              if (!list.length) { toast({ type: 'err', title: 'Nothing to copy yet' }); return; }
              await copyText(list.map((p) => (typeof p === 'string' ? p : p.password)).join('\n'));
              toast({ type: 'ok', title: 'Copied', msg: `${list.length} passwords` });
            },
          }),
        ),
      ),
    });

    /* ── passphrases / mangling ──────────────────────────────────────── */
    const ppWords = textField({ label: 'Words', value: '5', type: 'number', min: '2' });
    const ppSep = textField({ label: 'Separator', value: '-' });
    const mangleBase = textField({ label: 'Base word', placeholder: 'Winter2026' });
    const phraseCard = card({
      title: 'Passphrases & mangling', desc: 'Diceware-style phrases and rule-based mutations', icon: 'terminal', span: 'col-5',
      body: el('div.card-body', {},
        el('div.form-grid', {}, ppWords, ppSep),
        button({ label: 'Generate passphrase', icon: 'sparkles', block: true, onClick: () => act(() => invoke('generate_passphrase', { words: Number(ppWords.value) || 5, separator: ppSep.value || '-' }), 'Passphrase') }),
        el('div.hr'),
        mangleBase,
        button({ label: 'Mangle word', icon: 'zap', block: true, onClick: () => act(() => invoke('mangle_word', { base: mangleBase.value }), 'Mangle') }),
      ),
    });

    page.appendChild(el('div.bento', {}, pwCard, phraseCard));

    /* ── hashes & codecs ─────────────────────────────────────────────── */
    const hashInput = textField({ label: 'Hash or token', placeholder: '8846f7eaee8fb117ad06bdd830b7586c', mono: true });
    const hashCard = card({
      title: 'Hash identification', desc: 'Ranked candidates with Hashcat mode + John format', icon: 'search', span: 'col-6',
      body: el('div.card-body', {}, hashInput,
        el('div.btn-row', {}, button({ label: 'Identify', icon: 'search', variant: 'primary', onClick: () => act(() => invoke('identify_hash', { input: hashInput.value }), 'Hash id') })),
      ),
    });

    const codecName = selectField({ label: 'Codec', options: ['base64', 'base32', 'hex', 'url', 'html_entity', 'rot13', 'jwt'], value: 'base64' });
    const codecInput = areaField({ label: 'Input', rows: 3, placeholder: 'text or encoded value' });
    const codecCard = card({
      title: 'Encoders / decoders', desc: 'Round-trip transforms for payload crafting', icon: 'layers', span: 'col-6',
      body: el('div.card-body', {},
        el('div.form-grid', {}, codecName), codecInput,
        el('div.btn-row', {},
          button({ label: 'Encode', icon: 'zap', onClick: () => act(() => invoke('codec_transform', { codecName: codecName.value, input: codecInput.value, decode: false }), 'Encode') }),
          button({ label: 'Decode', icon: 'refresh', onClick: () => act(() => invoke('codec_transform', { codecName: codecName.value, input: codecInput.value, decode: true }), 'Decode') }),
        ),
      ),
    });
    page.appendChild(el('div.bento', {}, hashCard, codecCard));

    /* ── external tools ──────────────────────────────────────────────── */
    const runAuth = areaField({ label: 'Run authorization (JSON)', value: RUN_AUTH, rows: 3, hint: 'Required for every live tool run. Recorded in the audit log.' });
    const toolId = textField({ label: 'Tool id', placeholder: 'nikto', value: 'nikto' });
    const toolArgs = textField({ label: 'Arguments', placeholder: '-h, https://app.example.com', hint: 'Comma separated.' });
    const toolProfile = textField({ label: 'Profile', placeholder: 'default' });
    const toolsHost = el('div.card-body.tight');
    const toolsCard = card({
      title: 'Managed tools', desc: 'Provisioned binaries with risk tiers', icon: 'cpu', span: 'col-7',
      actions: [button({ label: 'Refresh', icon: 'refresh', size: 'sm', onClick: () => act(() => invoke('list_tools'), 'Tool detection', paintTools) })],
      body: toolsHost,
    });
    toolsHost.appendChild(empty({ icon: 'cpu', title: 'Not loaded', desc: 'Refresh to detect provisioned tools.' }));

    const runCard = card({
      title: 'Run a tool', desc: 'Executed in the managed workspace with capped output', icon: 'play', span: 'col-5',
      body: el('div.card-body', {},
        el('div.form-grid', {}, toolId, toolProfile), toolArgs, runAuth,
        el('div.btn-row', {},
          button({
            label: 'Provision', icon: 'download',
            onClick: () => act(() => invoke('provision_tool', { toolId: toolId.value, confirmDownload: true }), 'Provision', () => act(() => invoke('list_tools'), 'Tool detection', paintTools)),
          }),
          button({
            label: 'Run', icon: 'play', variant: 'primary',
            onClick: () => act(() => invoke('run_tool', {
              toolId: toolId.value,
              args: csvList(toolArgs.value),
              profile: toolProfile.value || null,
              projectId: store.projectId || null,
              checkId: null,
              authorizationJson: runAuth.value,
            }), 'Tool run'),
          }),
        ),
        el('div.row', { style: { marginTop: '4px' } },
          button({ label: 'Export manifests', icon: 'download', size: 'sm', onClick: () => act(() => invoke('export_tool_manifests'), 'Export manifests') }),
          button({
            label: 'Import manifests', icon: 'upload', size: 'sm',
            onClick: () => {
              const area = areaField({ label: 'Manifest JSON', rows: 8 });
              openImport(area);
            },
          }),
        ),
      ),
    });

    page.appendChild(el('div.bento', {}, toolsCard, runCard));

    /* ── credential audit ────────────────────────────────────────────── */
    const caEngine = selectField({ label: 'Engine', options: [['hashcat', 'Hashcat'], ['john', 'John the Ripper']], value: 'hashcat' });
    const caSample = textField({ label: 'Sample hash', placeholder: '$2y$10$…', mono: true, hint: 'Used to infer the mode when the job omits it.' });
    const caJob = areaField({
      label: 'Audit job (JSON)',
      value: JSON.stringify({ hash_file: 'hashes.txt', attack: { dictionary: { wordlist: 'rockyou.txt', rules: 'best64.rule' } }, authorized: true }, null, 2),
      rows: 9,
      hint: 'Command construction only — the plan is returned, nothing is launched.',
    });
    const caCard = card({
      title: 'Credential audit planner', desc: 'Authorized Hashcat / John command builder', icon: 'key', span: 'col-12', spot: false,
      body: el('div.card-body', {},
        el('div.form-grid', {}, caEngine, caSample),
        caJob,
        el('div.btn-row', {},
          button({ label: 'Build command', icon: 'terminal', variant: 'primary', onClick: () => act(() => invoke('build_credential_audit', { jobJson: caJob.value, engine: caEngine.value, sampleHash: caSample.value || null, johnFormat: null }), 'Credential audit') }),
          button({ label: 'Hash identification', icon: 'search', onClick: () => act(() => invoke('identify_hash', { input: caSample.value }), 'Hash id') }),
        ),
      ),
    });
    page.appendChild(caCard);

    /* ── approval & sandbox ──────────────────────────────────────────── */
    const opsInput = areaField({
      label: 'Approval input (JSON)',
      value: '{"risk":"high","reason":"authorized engagement","operator":"operator"}',
      rows: 5,
    });
    const gateCard = card({
      title: 'Approval gate & sandbox', desc: 'Offline policy evaluation before any bundle executes', icon: 'shield', span: 'col-12', spot: false,
      body: el('div.card-body', {}, opsInput,
        el('div.btn-row', {},
          button({ label: 'Vetted catalog', icon: 'layers', onClick: () => act(() => invoke('tool_catalog'), 'Tool catalog') }),
          button({ label: 'Approval gate', icon: 'lock', onClick: () => act(() => invoke('tool_approval_gate', { inputJson: opsInput.value }), 'Approval gate') }),
          button({ label: 'Sandbox plan', icon: 'cpu', onClick: () => act(() => invoke('tool_sandbox_plan', { inputJson: opsInput.value }), 'Sandbox plan') }),
          button({ label: 'Normalise output', icon: 'filter', onClick: () => act(() => invoke('tool_normalize', { input: opsInput.value }), 'Normalise') }),
        ),
      ),
    });
    page.appendChild(gateCard);

    page.appendChild(out.node);

    async function act(fn, label, after) {
      const res = await run(fn, out, { label });
      if (res !== undefined && after) after(res);
      return res;
    }

    function paintTools(rows) {
      const list = Array.isArray(rows) ? rows : rows?.tools || [];
      toolsHost.innerHTML = '';
      if (!list.length) {
        toolsHost.appendChild(empty({ icon: 'cpu', title: 'No tools provisioned', desc: 'Provision nikto, sqlmap, hashcat or john into the managed directory.' }));
        return;
      }
      toolsHost.appendChild(dataTable(list, { onRow: (r) => out.set(r, 'tool') }));
    }

    function openImport(area) {
      openDrawer({
        title: 'Import tool manifests',
        body: area,
        width: 'min(680px, 100vw)',
        foot: [
          el('span.spacer'),
          button({ label: 'Cancel', onClick: closeDrawer }),
          button({
            label: 'Import', icon: 'upload', variant: 'primary',
            onClick: async () => {
              const res = await act(() => invoke('import_tool_manifests', { manifestsJson: area.value }), 'Import manifests');
              if (res !== undefined) closeDrawer();
            },
          }),
        ],
      });
    }

    act(() => invoke('list_tools'), 'Tool detection', paintTools);
    return page;
  },
};
