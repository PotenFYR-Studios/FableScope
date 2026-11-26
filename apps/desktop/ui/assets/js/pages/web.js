import { invoke } from '../core/bridge.js';
import { store, csvList } from '../core/state.js';
import { el, icon, timeAgo, shortId } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge } from '../core/ui.js';
import { pickFile } from './engagement.js';

export default {
  id: 'web',
  title: 'Web & API',
  group: 'Offensive',
  icon: 'globe',
  subtitle: 'Crawl the app, run WSTG-mapped response analyzers, import API specs and inspect the asset inventory.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Web & API output', hint: 'Crawl, analyze or import a spec' });

    page.appendChild(pageHeader({
      eyebrow: 'web surface',
      title: 'Web & API testing',
      sub: 'A scope-guarded BFS crawler, header / CORS / cookie analyzers mapped to OWASP WSTG, and spec-driven endpoint inventory.',
      actions: [
        button({ label: 'Assets', icon: 'layers', onClick: loadAssets }),
        button({ label: 'Adapters', icon: 'network', onClick: loadAdapters }),
      ],
    }));

    /* crawl ------------------------------------------------------------ */
    const crawlUrl = textField({ label: 'Start URL', placeholder: 'https://app.example.com', required: true });
    const maxPages = textField({ label: 'Max pages', value: '25', type: 'number', min: '1', step: '1' });
    const crawlCard = card({
      title: 'Scoped crawler', desc: 'BFS with robots/sitemap, form and JS endpoint extraction', icon: 'globe', span: 'col-6', beam: true,
      body: el('div.card-body', {},
        el('div.form-grid', {}, crawlUrl, maxPages),
        el('div.btn-row', {},
          button({ label: 'Crawl site', icon: 'play', variant: 'primary', shimmer: true, onClick: () => act(() => invoke('crawl_site', { projectId: store.projectId, startUrl: crawlUrl.value, maxPages: Number(maxPages.value) || 25, allow: store.scope.allow, deny: store.scope.deny }), 'Crawl', loadAssets) }),
          button({ label: 'Analyze responses', icon: 'shield', onClick: () => act(() => invoke('web_analyze', { projectId: store.projectId, target: crawlUrl.value, allow: store.scope.allow, deny: store.scope.deny }), 'Web analyze') }),
        ),
      ),
    });

    /* raw http --------------------------------------------------------- */
    const fetchUrl = textField({ label: 'Fetch URL', placeholder: 'https://app.example.com/api/v1/health' });
    const policy = areaField({ label: 'HTTP policy (JSON)', value: '{}', rows: 3, hint: 'Timeouts, retries, headers — empty uses safe defaults.' });
    const httpCard = card({
      title: 'Baseline request', desc: 'One authorized request through fs-http', icon: 'activity', span: 'col-6',
      body: el('div.card-body', {}, fetchUrl, policy,
        el('div.btn-row', {}, button({ label: 'Send request', icon: 'play', onClick: () => act(() => invoke('http_fetch', { projectId: store.projectId, url: fetchUrl.value, allow: store.scope.allow, deny: store.scope.deny, policyJson: policy.value && policy.value !== '{}' ? policy.value : null }), 'HTTP fetch') })),
      ),
    });

    page.appendChild(el('div.bento', {}, crawlCard, httpCard));

    /* spec import ------------------------------------------------------ */
    const specKind = selectField({ label: 'Spec kind', options: [['openapi', 'OpenAPI 3.x'], ['swagger', 'Swagger 2.0'], ['graphql', 'GraphQL SDL']], value: 'openapi' });
    const specBody = areaField({ label: 'Specification', placeholder: 'Paste an OpenAPI document or GraphQL SDL…', rows: 9 });
    const specCard = card({
      title: 'API specification import', desc: 'Normalised into endpoint + parameter inventory', icon: 'network', span: 'col-6',
      body: el('div.card-body', {}, el('div.form-grid', {}, specKind), specBody,
        el('div.btn-row', {},
          button({ label: 'Load file', icon: 'upload', onClick: () => pickFile((t) => { specBody.value = t; }) }),
          button({ label: 'Import spec', icon: 'upload', variant: 'primary', onClick: () => act(() => invoke('import_api_spec', { projectId: store.projectId, kind: specKind.value, content: specBody.value }), 'Import spec', loadAssets) }),
        ),
      ),
    });

    /* adapters --------------------------------------------------------- */
    const adapterBody = areaField({ label: 'Adapter record (JSON)', value: '{"id":"cloud.prowler","module":"cloud","name":"Prowler"}', rows: 4 });
    const adapterCard = card({
      title: 'Adapter registry', desc: 'External tool / cloud posture importers', icon: 'layers', span: 'col-6',
      body: el('div.card-body', {}, adapterBody,
        el('div.btn-row', {},
          button({ label: 'List adapters', icon: 'list', onClick: loadAdapters }),
          button({ label: 'Upsert', icon: 'plus', variant: 'primary', onClick: () => act(() => invoke('upsert_adapter', { adapterJson: adapterBody.value }), 'Upsert adapter', loadAdapters) }),
        ),
      ),
    });

    page.appendChild(el('div.bento', {}, specCard, adapterCard));

    /* inventory -------------------------------------------------------- */
    const assetsHost = el('div.card-body.tight');
    page.appendChild(card({
      title: 'Asset inventory', desc: 'Endpoints, hosts and cloud assets discovered for this engagement', icon: 'layers', span: 'col-12',
      actions: [button({ label: 'Reload', icon: 'refresh', size: 'sm', onClick: loadAssets }), button({ label: 'Adapters', icon: 'network', size: 'sm', onClick: loadAdapters })],
      body: assetsHost,
    }));

    page.appendChild(out.node);

    async function act(fn, label, after) {
      const res = await run(fn, out, { label });
      if (res !== undefined && after) after();
      return res;
    }

    async function loadAssets() {
      if (!store.projectId) {
        assetsHost.innerHTML = '';
        assetsHost.appendChild(empty({ icon: 'folder', title: 'No engagement selected', desc: 'Assets are scoped to a project.' }));
        return;
      }
      const rows = await invoke('list_assets', { projectId: store.projectId }).catch(() => []);
      assetsHost.innerHTML = '';
      if (!Array.isArray(rows) || !rows.length) {
        assetsHost.appendChild(empty({ icon: 'globe', title: 'No assets discovered', desc: 'Crawl a target or import an API spec to build the inventory.' }));
        return;
      }
      assetsHost.appendChild(dataTable(rows, { onRow: (r) => out.set(r, 'asset') }));
    }

    async function loadAdapters() {
      const rows = await invoke('list_adapters', { module: null }).catch(() => []);
      out.set(rows, 'adapter registry');
    }

    loadAssets();
    return page;
  },
};
