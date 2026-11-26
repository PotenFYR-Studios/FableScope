import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon, copyText, shortId } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge, toast, openDrawer, closeDrawer } from '../core/ui.js';

export default {
  id: 'oob',
  title: 'OOB validation',
  group: 'Offensive',
  icon: 'radio',
  subtitle: 'Out-of-band confirmation for SSRF, blind RCE, XXE and blind SQL injection — no VPS or domain required.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'OOB output', hint: 'Mint a payload or match callbacks' });

    page.appendChild(pageHeader({
      eyebrow: 'confirmation',
      title: 'Out-of-band validation',
      sub: 'Every payload carries a correlation id. A finding is only promoted when a matching interaction arrives — deterministic proof instead of guesswork.',
      actions: [button({ label: 'How it works', icon: 'sparkles', onClick: explain })],
    }));

    const domain = textField({ label: 'Interaction domain', placeholder: 'xxxx.oast.pro', required: true, hint: 'Any DNS/HTTP collector you control — public collaborator, self-hosted, or your own domain.' });
    const klass = selectField({
      label: 'Vulnerability class',
      options: [['ssrf', 'SSRF'], ['blind_rce', 'Blind RCE'], ['xxe', 'XXE'], ['blind_sqli', 'Blind SQLi'], ['dns', 'DNS exfiltration']],
      value: 'ssrf',
    });
    const target = textField({ label: 'Target', placeholder: 'https://app.example.com/fetch?url=', hint: 'Recorded with the payload so the evidence stays traceable.' });
    const checkId = textField({ label: 'Check id', placeholder: 'WSTG-INPV-19', hint: 'Optional link to the checklist item being validated.' });

    const mintCard = card({
      title: 'Mint payload', desc: 'Correlation id + class-specific templates', icon: 'radio', span: 'col-7', beam: true,
      body: el('div.card-body', {},
        el('div.form-grid', {}, domain, klass),
        el('div.form-grid.wide', {}, target, checkId),
        button({ label: 'Mint payload', icon: 'zap', variant: 'primary', shimmer: true, onClick: mint }),
      ),
    });

    const classes = card({
      title: 'Supported classes', desc: 'Templates stay non-destructive by design', icon: 'layers', span: 'col-5',
      body: el('div.card-body.tight', {},
        ...CLASS_INFO.map(([name, desc]) => el('div.row-item',
          el('span.row-ico', {}, icon('radio')),
          el('div.row-main', {}, el('span.row-title', { text: name }), el('span.row-sub', { text: desc })),
        )),
      ),
    });

    page.appendChild(el('div.bento', {}, mintCard, classes));

    /* callbacks --------------------------------------------------------- */
    const callbacks = areaField({
      label: 'Observed interactions (JSON)',
      value: '[\n  {"host": "TOKEN.oast.pro", "protocol": "dns", "at": "2026-01-01T00:00:00Z"}\n]',
      rows: 7,
      hint: 'Paste the collector export or query your provider API and drop the rows here.',
    });
    const matchCard = card({
      title: 'Match interactions', desc: 'Correlate callbacks to minted payloads and promote findings', icon: 'check', span: 'col-7',
      body: el('div.card-body', {}, callbacks,
        el('div.btn-row', {},
          button({ label: 'Match & promote', icon: 'check', variant: 'primary', onClick: match }),
          button({ label: 'Load example', icon: 'download', onClick: () => { callbacks.value = EXAMPLE; } }),
        ),
      ),
    });

    const flow = card({
      title: 'Validation flow', desc: 'Why this keeps false positives out', icon: 'shield', span: 'col-5',
      body: el('div.card-body', {},
        ...STEPS.map((s, i) => el('div.row', { style: { alignItems: 'flex-start', gap: '9px' } },
          el('span.avatar', { text: String(i + 1) }),
          el('div', { style: { minWidth: 0 } }, el('div.card-title', { text: s[0] }), el('div.card-desc', { text: s[1] })),
        )),
      ),
    });

    page.appendChild(el('div.bento', {}, matchCard, flow));
    page.appendChild(out.node);

    async function mint() {
      const res = await run(() => invoke('oob_mint', { providerDomain: domain.value, class: klass.value, target: target.value, checkId: checkId.value || null }), out, { label: 'Mint payload', success: 'Payload minted' });
      if (!res) return;
      const payloads = res.payloads || res.templates || [];
      openDrawer({
        title: 'Payload minted',
        sub: `token ${res.token || res.correlation_id || shortId(res.id) || '—'}`,
        body: [
          el('div.row', {}, badge(klass.value, 'accent'), badge('awaiting interaction', 'warn'), el('span.spacer'),
            button({ label: 'Copy token', icon: 'copy', size: 'sm', onClick: async () => { await copyText(res.token || res.correlation_id || ''); toast({ type: 'ok', title: 'Token copied' }); } })),
          Array.isArray(payloads) && payloads.length
            ? el('div.stack', {}, ...payloads.map((p) => el('div.card', { style: { background: 'var(--bg-2)' } },
              el('div.card-body', { style: { gap: '7px' } },
                el('div.row', {}, badge(p.class || p.kind || 'payload', 'info'), el('span.spacer'),
                  button({ label: 'Copy', icon: 'copy', size: 'sm', onClick: async () => { await copyText(p.payload || p.template || JSON.stringify(p)); toast({ type: 'ok', title: 'Payload copied' }); } })),
                el('pre.code', { text: p.payload || p.template || JSON.stringify(p, null, 2) }),
              ),
            )))
            : el('pre.code', { text: JSON.stringify(res, null, 2) }),
          el('p.faint', { style: { fontSize: '11px' }, text: 'Send the payload with the authorized test, then paste the observed interaction into “Match interactions”.' }),
        ],
        foot: [el('span.spacer'), button({ label: 'Close', onClick: closeDrawer })],
      });
    }

    async function match() {
      try { JSON.parse(callbacks.value); } catch (e) { toast({ type: 'err', title: 'Invalid JSON', msg: e.message }); return; }
      await run(() => invoke('oob_match', { projectId: store.projectId, callbacksJson: callbacks.value }), out, { label: 'Match callbacks', success: 'Callbacks processed' });
    }

    function explain() {
      openDrawer({
        title: 'How OOB validation works',
        body: [
          el('p', { style: { fontSize: '12.5px', color: 'var(--text-2)', lineHeight: '1.7' }, text: 'Blind vulnerabilities never show up in a response body. Instead of guessing from timing or error text, FableScope embeds a unique correlation id in a payload that points at an interaction collector.' }),
          el('pre.code', { text: 'payload → https://<token>.oast.pro/\ncollector logs DNS/HTTP hit → export\nmatch → confirmed interaction → finding' }),
          el('p', { style: { fontSize: '12.5px', color: 'var(--text-2)', lineHeight: '1.7' }, text: 'The engine is provider-pluggable: any collector that reports the hostname it received works. Nothing is sent by FableScope itself — you decide when the payload is delivered, inside your authorization window.' }),
        ],
        foot: [el('span.spacer'), button({ label: 'Got it', onClick: closeDrawer })],
      });
    }

    return page;
  },
};

const CLASS_INFO = [
  ['SSRF', 'URL fetch, redirect and protocol smuggling templates'],
  ['Blind RCE', 'Command substitution / shell metacharacter probes'],
  ['XXE', 'External entity declarations for file and network exfiltration'],
  ['Blind SQLi', 'DNS-capable payloads for MySQL, MSSQL, Oracle, PostgreSQL'],
  ['DNS', 'Raw DNS exfiltration chains for custom protocols'],
];

const STEPS = [
  ['Mint', 'A payload is generated with a unique token and stored locally.'],
  ['Deliver', 'You send it inside an authorized test — manually or through an adapter.'],
  ['Collect', 'Your interaction server records the hit and exports it.'],
  ['Match', 'FableScope correlates the token, confirms the class and promotes a finding.'],
];

const EXAMPLE = `[
  {"host": "9f2c1a.example.oast.pro", "protocol": "dns", "at": "${new Date().toISOString()}"}
]`;
