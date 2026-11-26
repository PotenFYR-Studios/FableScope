import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge } from '../core/ui.js';
import { pickFile } from './engagement.js';
import { importDrawer } from './recon.js';

export default {
  id: 'ad',
  title: 'Active Directory',
  group: 'Specialist',
  icon: 'users',
  subtitle: 'Authorized offline analysis of AD artifacts — dump parsing, BloodHound import and tool-output normalisation.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'AD analysis output', hint: 'Parse a dump or import BloodHound data' });

    page.appendChild(pageHeader({
      eyebrow: 'specialist · analysis only',
      title: 'Active Directory',
      sub: 'FableScope analyses exports you already collected. It never contacts a domain controller, never cracks a hash here, and keeps secrets redacted in the ledger.',
      actions: [
        button({ label: 'Import adapters', icon: 'network', onClick: () => act(() => invoke('list_import_adapters'), 'Adapters') }),
      ],
    }));

    const dump = areaField({
      label: 'Artifact text',
      placeholder: 'NTDS.dit / secretsdump rows, NetNTLMv2 responses, or $krb5tgs$ / $krb5asrep$ lines…',
      rows: 10,
      hint: 'Hashes are classified and de-duplicated; raw secrets are never written to the report.',
    });

    const parseCard = card({
      title: 'Parse dump', desc: 'Accounts, hash classes, kerberoastable and AS-REP targets', icon: 'key', span: 'col-7', beam: true,
      body: el('div.card-body', {}, dump,
        el('div.btn-row', {},
          button({ label: 'Load file', icon: 'upload', onClick: () => pickFile((t) => { dump.value = t; }) }),
          button({ label: 'Analyze dump', icon: 'play', variant: 'primary', shimmer: true, onClick: () => act(() => invoke('ad_parse_dump', { projectId: store.projectId, text: dump.value }), 'AD parse') }),
        ),
      ),
    });

    const bhKind = selectField({ label: 'BloodHound entity', options: [['user', 'Users'], ['computer', 'Computers'], ['group', 'Groups']], value: 'user' });
    const bhCard = card({
      title: 'BloodHound import', desc: 'Graph entities normalised into assets and attack-path context', icon: 'network', span: 'col-5',
      body: el('div.card-body', {}, bhKind,
        el('p.faint', { style: { fontSize: '11px' }, text: 'Paste BloodHound JSON into the artifact box, then import.' }),
        el('div.btn-row', {},
          button({ label: 'Import entity', icon: 'upload', onClick: () => act(() => invoke('ad_import_bloodhound', { projectId: store.projectId, kind: bhKind.value, content: dump.value }), 'BloodHound import') }),
        ),
      ),
    });

    page.appendChild(el('div.bento', {}, parseCard, bhCard));

    /* adapter import ---------------------------------------------------- */
    const adapterId = textField({ label: 'Adapter id', value: 'import.nuclei', hint: 'import.nuclei · import.nmap · import.naabu · custom' });
    const adapterCard = card({
      title: 'Normalise external tool output', desc: 'Nuclei, Nmap, Naabu and friends into findings/assets', icon: 'layers', span: 'col-12',
      body: el('div.card-body', {},
        el('div.form-grid', {}, adapterId),
        el('div.btn-row', {},
          button({ label: 'List adapters', icon: 'list', onClick: () => act(() => invoke('list_import_adapters'), 'Adapters') }),
          button({
            label: 'Import output', icon: 'upload', variant: 'primary',
            onClick: () => {
              const area = areaField({ label: 'Tool output', placeholder: 'Nuclei JSONL, Nmap XML…', rows: 10 });
              return importDrawer('Import tool output', [area], () => invoke('import_tool_output', { projectId: store.projectId, adapterId: adapterId.value, content: area.value }), out);
            },
          }),
        ),
      ),
    });
    page.appendChild(adapterCard);

    /* posture notes ----------------------------------------------------- */
    page.appendChild(card({
      title: 'Collection boundaries', desc: 'What this module will not do', icon: 'shield', span: 'col-12', spot: false,
      body: el('div.card-body', {},
        el('div.grid-3', {},
          boundary('No live LDAP / SMB', 'Nothing here touches a domain controller or network share.'),
          boundary('No cracking', 'Hash classification and command building happen in the Toolkit under gating; execution is external.'),
          boundary('Secrets stay local', 'The secret store encrypts values; reports redact them by default.'),
        ),
      ),
    }));

    page.appendChild(out.node);

    async function act(fn, label) {
      return run(fn, out, { label });
    }

    return page;
  },
};

function boundary(title, desc) {
  return el('div', { style: { display: 'flex', gap: '9px', alignItems: 'flex-start', padding: '10px', borderRadius: '10px', background: 'var(--bg-2)', border: '1px solid var(--line)' } },
    el('span.row-ico', {}, icon('lock')),
    el('div', { style: { minWidth: 0 } }, el('div.card-title', { text: title }), el('div.card-desc', { text: desc })),
  );
}
