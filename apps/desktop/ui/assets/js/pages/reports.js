import { invoke } from '../core/bridge.js';
import { store, projectName } from '../core/state.js';
import { el, icon, download } from '../core/dom.js';
import { pageHeader, card, button, selectField, dataTable, run, resultPanel, empty, toast, badge, previewHtml } from '../core/ui.js';

const FORMATS = [
  { id: 'md', label: 'Markdown', icon: 'file', desc: 'Narrative report for humans and diffs.', mime: 'text/markdown', ext: 'md' },
  { id: 'html', label: 'HTML', icon: 'globe', desc: 'Self-contained finding report.', mime: 'text/html', ext: 'html' },
  { id: 'enterprise', label: 'Enterprise HTML', icon: 'layers', desc: 'Executive summary, KPIs, coverage appendix.', mime: 'text/html', ext: 'html' },
  { id: 'json', label: 'JSON', icon: 'database', desc: 'Machine-readable findings + checklist.', mime: 'application/json', ext: 'json' },
  { id: 'csv', label: 'CSV', icon: 'list', desc: 'Spreadsheet import for trackers.', mime: 'text/csv', ext: 'csv' },
  { id: 'sarif', label: 'SARIF', icon: 'shield', desc: 'CI / code-scanning ingestion.', mime: 'application/json', ext: 'sarif' },
];

export default {
  id: 'reports',
  title: 'Reports',
  group: 'Deliver',
  icon: 'file',
  subtitle: 'Export evidence-backed deliverables in six formats, plus confirmed-checklist appendices.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Report output', hint: 'Pick a format to render the deliverable', maxHeight: 620 });

    page.appendChild(pageHeader({
      eyebrow: 'deliverables',
      title: 'Reporting',
      sub: `Reports are generated from the stored ledger for ${projectName() || 'the selected engagement'} — no manual copy-paste, no drift between finding and appendix.`,
      actions: [
        button({ label: 'Preview HTML', icon: 'globe', onClick: () => exportFormat('html') }),
        button({ label: 'Download Markdown', icon: 'download', variant: 'primary', shimmer: true, onClick: () => exportFormat('md', true) }),
      ],
    }));

    /* format grid ------------------------------------------------------ */
    const grid = el('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: '12px' } });
    for (const f of FORMATS) grid.appendChild(formatCard(f, out));
    page.appendChild(grid);

    /* appendices ------------------------------------------------------- */
    const appendices = card({
      title: 'Appendices & bundles', desc: 'Portable artefacts that travel with the report', icon: 'layers', span: 'col-12',
      body: el('div.card-body', {},
        el('div.grid-3', {},
          appendix('Confirmed checklist (JSON)', 'Full review with evidence references', 'export_confirmed_checklist', 'checklist-review.json', out),
          appendix('Confirmed checklist (CSV)', 'One row per check, tracker friendly', 'export_confirmed_checklist_csv', 'checklist-review.csv', out),
          appendix('Confirmed checklist (HTML)', 'Printable appendix', 'export_confirmed_checklist_html', 'checklist-review.html', out),
          appendix('Project bundle', 'Re-importable workspace snapshot', 'export_project', 'project-bundle.json', out),
          appendix('Timeline', 'Chronological engagement history', 'project_timeline', 'timeline.json', out),
        ),
      ),
    });
    page.appendChild(appendices);

    page.appendChild(out.node);

    async function exportFormat(format, direct = false) {
      if (!store.projectId) { toast({ type: 'err', title: 'No engagement selected', msg: 'Create or select an engagement first.' }); return; }
      const res = await run(() => invoke('export_project_report', { projectId: store.projectId, format }), out, { label: `Export ${format}` });
      if (!res) return;
      const meta = FORMATS.find((f) => f.id === format) || { ext: 'txt', mime: 'text/plain' };
      const content = res.content ?? '';
      if (direct) {
        download(reportName(meta.ext), content, meta.mime);
        toast({ type: 'ok', title: 'Report downloaded', msg: reportName(meta.ext) });
      } else if (format === 'html' || format === 'enterprise') {
        previewHtml(content, `${meta.ext === 'html' ? 'HTML' : format} report`);
      }
    }

    function appendix(title, desc, cmd, filename, panel) {
      return el('div.card', { style: { background: 'var(--bg-2)' } },
        el('div.card-body', { style: { gap: '8px' } },
          el('div.row', {}, el('span.row-ico', {}, icon('download')), el('div.card-title', { text: title })),
          el('div.card-desc', { text: desc }),
          button({
            label: 'Generate', icon: 'download', size: 'sm', block: true,
            onClick: async () => {
              const res = await run(() => invoke(cmd, { projectId: store.projectId }), panel, { label: title });
              if (!res) return;
              const content = typeof res === 'string' ? res : res.content ?? JSON.stringify(res, null, 2);
              download(filename, content);
              toast({ type: 'ok', title: 'Downloaded', msg: filename });
            },
          }),
        ),
      );
    }

    return page;
  },
};

function formatCard(f, out) {
  return el('div.card.spot',
    el('div.card-body', { style: { gap: '9px' } },
      el('div.row', {},
        el('span.row-ico', {}, icon(f.icon)),
        el('div.card-title', { text: f.label }),
        el('span.spacer'),
        badge(f.ext, 'accent'),
      ),
      el('div.card-desc', { text: f.desc }),
      el('div.btn-row', { style: { marginTop: '2px' } },
        button({
          label: 'Render', icon: 'play', size: 'sm',
          onClick: () => render(f, out, false),
        }),
        button({
          label: 'Download', icon: 'download', size: 'sm',
          onClick: () => render(f, out, true),
        }),
      ),
    ),
  );
}

async function render(f, out, direct) {
  if (!store.projectId) { toast({ type: 'err', title: 'No engagement selected' }); return; }
  const res = await run(() => invoke('export_project_report', { projectId: store.projectId, format: f.id }), out, { label: `${f.label} report` });
  if (!res) return;
  const content = res.content ?? '';
  if (direct) {
    download(reportName(f.ext), content, f.mime);
    toast({ type: 'ok', title: 'Downloaded', msg: reportName(f.ext) });
    return;
  }
  if (f.id === 'html' || f.id === 'enterprise') {
    previewHtml(content, `${f.label} report`);
  }
}

function reportName(ext) {
  const slug = (projectName() || 'fablescope').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  return `${slug}-report.${ext}`;
}
