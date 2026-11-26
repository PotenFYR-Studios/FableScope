import { invoke, isPreview } from '../core/bridge.js';
import { store, set, setTheme, refreshProjects } from '../core/state.js';
import { el, icon, download, bytes } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, selectField, dataTable, run, resultPanel, empty, badge, toast, keyValueList } from '../core/ui.js';

export default {
  id: 'settings',
  title: 'Settings',
  group: 'Operate',
  icon: 'settings',
  subtitle: 'Workspace configuration, settings profiles, appearance and local database maintenance.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Settings output', hint: 'Config, profiles and maintenance' });

    page.appendChild(pageHeader({
      eyebrow: 'workspace',
      title: 'Settings',
      sub: 'Configuration is versioned in SQLite, so a profile can be resolved and audited like any other artefact.',
      actions: [
        button({ label: 'Reload config', icon: 'refresh', onClick: loadConfig }),
        button({ label: 'Save config', icon: 'check', variant: 'primary', shimmer: true, onClick: saveConfig }),
      ],
    }));

    const editor = areaField({ label: 'Workspace config (JSON)', rows: 18, hint: 'Secrets are referenced, never inlined. Invalid JSON is rejected before it reaches storage.' });
    const configCard = card({
      title: 'Configuration', desc: 'Live document read from the store', icon: 'settings', span: 'col-7',
      actions: [
        button({ label: 'Defaults', icon: 'sparkles', size: 'sm', onClick: () => act(() => invoke('get_default_config'), 'Defaults', (res) => { editor.value = JSON.stringify(res, null, 2); }) }),
        button({ label: 'Download', icon: 'download', size: 'sm', onClick: () => download('fablescope-config.json', editor.value, 'application/json') }),
      ],
      body: el('div.card-body', {}, editor),
    });

    /* profiles ---------------------------------------------------------- */
    const profileId = textField({ label: 'Profile id', value: 'default' });
    const profileName = textField({ label: 'Name', value: 'Default' });
    const profileScope = selectField({ label: 'Scope', options: [['global', 'Global'], ['project', 'Project'], ['module', 'Module']], value: 'global' });
    const overrides = areaField({ label: 'Overrides (JSON)', value: '{}', rows: 4 });

    const profileCard = card({
      title: 'Settings profiles', desc: 'Inheritance with explicit overrides', icon: 'layers', span: 'col-5',
      body: el('div.card-body', {},
        profileId, profileName, profileScope,
        el('div.btn-row', {},
          button({ label: 'Save profile', icon: 'check', onClick: () => act(() => invoke('save_settings_profile', { id: profileId.value, name: profileName.value, scope: profileScope.value, configJson: editor.value || '{}' }), 'Save profile') }),
          button({ label: 'List', icon: 'list', onClick: () => act(() => invoke('list_settings_profiles'), 'Profiles') }),
        ),
        el('div.hr'),
        overrides,
        button({ label: 'Resolve profile', icon: 'refresh', block: true, onClick: () => act(() => invoke('resolve_settings_profile', { id: profileId.value, overridesJson: overrides.value || '{}' }), 'Resolve profile') }),
      ),
    });

    page.appendChild(el('div.bento', {}, configCard, profileCard));

    /* appearance -------------------------------------------------------- */
    const themeCard = card({
      title: 'Appearance', desc: 'Local preference — not synced', icon: 'sun', span: 'col-4',
      body: el('div.card-body', {},
        el('div.seg', {},
          ...[['dark', 'Dark'], ['light', 'Light']].map(([value, label]) => el('button', {
            type: 'button', class: store.theme === value ? 'on' : '', text: label,
            onclick: () => { setTheme(value); paintTheme(); },
          })),
        ),
        el('div.checkline', { style: { marginTop: '4px' } },
          el('input', { type: 'checkbox', checked: store.autoRefresh, onchange: (e) => set({ autoRefresh: e.target.checked }) }),
          el('span', { text: 'Refresh ledgers when a page opens' }),
        ),
      ),
    });
    const paintTheme = () => {
      const seg = themeCard.querySelector('.seg');
      Array.from(seg.children).forEach((b) => b.classList.toggle('on', b.textContent.toLowerCase() === store.theme));
    };

    /* database ---------------------------------------------------------- */
    const backupPath = textField({ label: 'Backup destination', value: 'fablescope-backup.db' });
    const dbCard = card({
      title: 'Local database', desc: 'Backup, vacuum and integrity check', icon: 'database', span: 'col-8',
      body: el('div.card-body', {}, el('div.form-grid', {}, backupPath),
        el('div.btn-row', {},
          button({ label: 'Backup now', icon: 'download', onClick: () => act(() => invoke('backup_database', { path: backupPath.value }), 'Backup', () => toast({ type: 'ok', title: 'Backup written', msg: backupPath.value })) }),
          button({ label: 'Maintenance', icon: 'refresh', onClick: () => act(() => invoke('db_maintenance'), 'Maintenance') }),
          button({ label: 'Refresh projects', icon: 'folder', onClick: () => act(() => refreshProjects(), 'Projects') }),
        ),
      ),
    });

    page.appendChild(el('div.bento', {}, themeCard, dbCard));

    /* about ------------------------------------------------------------- */
    const aboutHost = el('div.card-body');
    const aboutCard = card({
      title: 'About this build', desc: 'Runtime, storage path and module inventory', icon: 'cpu', span: 'col-12', spot: false,
      body: aboutHost,
    });
    page.appendChild(aboutCard);

    page.appendChild(out.node);

    async function act(fn, label, after) {
      const res = await run(fn, out, { label });
      if (res !== undefined && after) after(res);
      return res;
    }

    async function loadConfig() {
      const res = await act(() => invoke('get_config'), 'Config');
      if (res !== undefined) editor.value = JSON.stringify(res, null, 2);
    }

    async function saveConfig() {
      try { JSON.parse(editor.value); } catch (e) { toast({ type: 'err', title: 'Invalid JSON', msg: e.message }); return; }
      await act(() => invoke('save_config', { configJson: editor.value }), 'Save config', () => toast({ type: 'ok', title: 'Configuration saved' }));
    }

    async function loadAbout() {
      try {
        const [info, health] = await Promise.all([invoke('app_info'), invoke('health').catch(() => 'unknown')]);
        aboutHost.innerHTML = '';
        aboutHost.appendChild(keyValueList({
          version: info.version || '1.0.0',
          engine: health,
          storage: info.db_path || 'unknown',
          platform: info.os ? `${info.os}/${info.arch}` : 'unknown',
          modules: `${(info.modules || []).length} registered`,
          runtime: isPreview ? 'browser preview (no backend)' : 'Tauri desktop',
          theme: store.theme,
        }));
        if (Array.isArray(info.modules)) {
          aboutHost.appendChild(el('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '6px' } },
            ...info.modules.map((m) => badge(`${m.name}: ${m.status}`, m.status === 'implemented' ? 'ok' : 'info'))));
        }
      } catch (err) {
        aboutHost.innerHTML = '';
        aboutHost.appendChild(empty({ icon: 'alert', title: 'Runtime info unavailable', desc: err.message }));
      }
    }

    loadConfig();
    loadAbout();
    page._onShow = () => { loadConfig(); loadAbout(); };
    return page;
  },
};
