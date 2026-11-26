import { invoke } from '../core/bridge.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, dataTable, run, resultPanel, empty, badge, toast } from '../core/ui.js';

export default {
  id: 'wordlists',
  title: 'Wordlists',
  group: 'Offensive',
  icon: 'list',
  subtitle: 'Immutable wordlist versions with pinning, integrity hashes, provenance and hit-rate feedback.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Wordlist output', hint: 'Sources, versions and smart packs' });

    page.appendChild(pageHeader({
      eyebrow: 'payload sources',
      title: 'Wordlists & packs',
      sub: 'Versions are content-addressed. Pinning makes a scan reproducible and rollback is a pointer move, never a re-download.',
      actions: [
        button({ label: 'Registry', icon: 'list', onClick: () => act(() => invoke('list_wordlist_sources'), 'Sources') }),
        button({ label: 'Packs', icon: 'layers', onClick: () => act(() => invoke('list_wordlist_packs'), 'Packs') }),
      ],
    }));

    const sourcesHost = el('div.card-body.tight');
    const sourcesCard = card({
      title: 'Source registry', desc: 'Built-in and operator-added sources', icon: 'database', span: 'col-6',
      actions: button({ label: 'Reload', icon: 'refresh', size: 'sm', onClick: loadSources }),
      body: sourcesHost,
    });
    sourcesHost.appendChild(empty({ icon: 'database', title: 'Not loaded', desc: 'Reload to read the registry.' }));

    /* version ops ------------------------------------------------------- */
    const sourceId = textField({ label: 'Source id', placeholder: 'seclists' });
    const version = textField({ label: 'Version label', placeholder: '2026.01' });
    const content = areaField({ label: 'Content', rows: 6, placeholder: 'word\nper\nline' });
    const versionCard = card({
      title: 'Add a version', desc: 'Content is hashed, stored immutably and attributed', icon: 'upload', span: 'col-6', beam: true,
      body: el('div.card-body', {},
        el('div.form-grid', {}, sourceId, version), content,
        button({
          label: 'Store version', icon: 'upload', variant: 'primary', block: true,
          onClick: () => act(() => invoke('add_wordlist_version', { sourceId: sourceId.value, version: version.value, content: content.value }), 'Add version', loadSources),
        }),
      ),
    });

    page.appendChild(el('div.bento', {}, sourcesCard, versionCard));

    /* pins -------------------------------------------------------------- */
    const pinSha = textField({ label: 'Version hash (sha256)', placeholder: 'leave blank to pin latest', mono: true });
    const pinCard = card({
      title: 'Pin & rollback', desc: 'Reproducible scans — pin a hash, roll back instantly', icon: 'lock', span: 'col-7',
      body: el('div.card-body', {},
        el('div.form-grid', {}, sourceId, pinSha),
        el('div.btn-row', {},
          button({ label: 'List versions', icon: 'list', onClick: () => act(() => invoke('list_wordlist_versions', { sourceId: sourceId.value }), 'Versions') }),
          button({ label: 'Pin version', icon: 'lock', onClick: () => act(() => invoke('pin_wordlist_version', { sourceId: sourceId.value, sha256: pinSha.value || null, rollback: false }), 'Pin version') }),
          button({ label: 'Rollback', icon: 'refresh', variant: 'danger', onClick: () => act(() => invoke('pin_wordlist_version', { sourceId: sourceId.value, sha256: pinSha.value || null, rollback: true }), 'Rollback') }),
        ),
      ),
    });

    /* packs ------------------------------------------------------------- */
    const packJson = areaField({
      label: 'Pack JSON',
      value: JSON.stringify({ name: 'api-paths', words: ['admin', 'internal', 'v1', 'graphql'] }, null, 2),
      rows: 8,
    });
    const packCard = card({
      title: 'Smart pack', desc: 'Save a curated pack for reuse across engagements', icon: 'sparkles', span: 'col-5',
      body: el('div.card-body', {}, packJson,
        button({ label: 'Save pack', icon: 'plus', variant: 'primary', block: true, onClick: () => act(() => invoke('save_wordlist_pack', { packJson: packJson.value }), 'Save pack', () => act(() => invoke('list_wordlist_packs'), 'Packs')) }),
      ),
    });

    page.appendChild(el('div.bento', {}, pinCard, packCard));
    page.appendChild(out.node);

    async function act(fn, label, after) {
      const res = await run(fn, out, { label });
      if (res !== undefined && after) after();
      return res;
    }

    async function loadSources() {
      const rows = await invoke('list_wordlist_sources').catch(() => []);
      sourcesHost.innerHTML = '';
      if (!Array.isArray(rows) || !rows.length) {
        sourcesHost.appendChild(empty({ icon: 'database', title: 'No sources registered' }));
        return;
      }
      sourcesHost.appendChild(dataTable(rows, { onRow: (r) => out.set(r, 'source') }));
    }

    loadSources();
    return page;
  },
};
