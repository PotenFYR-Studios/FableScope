import { invoke } from '../core/bridge.js';
import { store } from '../core/state.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, areaField, dataTable, run, resultPanel, empty, sevBadge, badge } from '../core/ui.js';
import { pickFile } from './engagement.js';

const SAMPLE = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE"/>
  <application android:allowBackup="true" android:debuggable="true"
      android:usesCleartextTraffic="true" android:exported="true">
    <activity android:name=".DeepLinkActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <data android:scheme="https" android:host="example.com"/>
      </intent-filter>
    </activity>
  </application>
</manifest>`;

export default {
  id: 'mobile',
  title: 'Mobile',
  group: 'Specialist',
  icon: 'phone',
  subtitle: 'MASVS-mapped static analysis of Android manifests, with medium and high issues promoted to findings.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Mobile analysis', hint: 'Paste or load an AndroidManifest.xml' });

    page.appendChild(pageHeader({
      eyebrow: 'specialist · static',
      title: 'Mobile assessment',
      sub: 'Manifest analysis catches exported components, debuggable builds, cleartext traffic and backup exposure before you ever install the APK.',
      actions: [button({ label: 'Load sample manifest', icon: 'download', onClick: () => { manifest.value = SAMPLE; } })],
    }));

    const manifest = areaField({ label: 'AndroidManifest.xml', placeholder: '<manifest …>', rows: 16, hint: 'Pull it with apktool / jadx; aapt2 dump is also accepted.' });

    const summaryHost = el('div.grid-4');
    const analysisCard = card({
      title: 'Manifest analyzer', desc: 'MASVS checks with severity and remediation', icon: 'phone', span: 'col-7', beam: true,
      body: el('div.card-body', {}, manifest,
        el('div.btn-row', {},
          button({ label: 'Load file', icon: 'upload', onClick: () => pickFile((t) => { manifest.value = t; }) }),
          button({ label: 'Analyze', icon: 'shield', variant: 'primary', shimmer: true, onClick: analyze }),
        ),
      ),
    });

    const obsHost = el('div.card-body.tight');
    const obsCard = card({
      title: 'Observations', desc: 'Click a row for the full detail', icon: 'list', span: 'col-5',
      body: obsHost,
    });
    obsHost.appendChild(empty({ icon: 'phone', title: 'No analysis yet', desc: 'Paste a manifest and press Analyze.' }));

    page.appendChild(summaryHost);
    page.appendChild(el('div.bento', {}, analysisCard, obsCard));
    page.appendChild(out.node);

    async function analyze() {
      const res = await run(() => invoke('mobile_analyze_manifest', { projectId: store.projectId, content: manifest.value }), out, { label: 'Analyze manifest', success: 'Analysis complete' });
      if (!res) return;
      const observations = res.observations || [];
      const summary = res.summary || {};
      summaryHost.innerHTML = '';
      const counts = { high: 0, medium: 0, low: 0, info: 0 };
      for (const o of observations) counts[String(o.severity || 'info').toLowerCase()] = (counts[String(o.severity || 'info').toLowerCase()] || 0) + 1;
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('phone')), el('span.stat-label', { text: 'Checks' })),
        el('div.stat-value', { text: String(observations.length) }),
        el('div.stat-foot', { text: `${summary.passed ?? '—'} passed · ${summary.failed ?? '—'} failed` }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('alert')), el('span.stat-label', { text: 'High' })),
        el('div.stat-value', { text: String(counts.high || 0) }),
        el('div.stat-foot', { text: 'promoted to findings' }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('activity')), el('span.stat-label', { text: 'Medium' })),
        el('div.stat-value', { text: String(counts.medium || 0) }),
        el('div.stat-foot', { text: 'review recommended' }),
      ));
      summaryHost.appendChild(el('div.stat', {},
        el('div.stat-top', {}, el('span.stat-ico', {}, icon('check')), el('span.stat-label', { text: 'Low / info' })),
        el('div.stat-value', { text: String((counts.low || 0) + (counts.info || 0)) }),
        el('div.stat-foot', { text: 'informational' }),
      ));

      obsHost.innerHTML = '';
      if (!observations.length) {
        obsHost.appendChild(empty({ icon: 'check', title: 'No issues found', desc: 'The manifest passed every check in this build.' }));
        return;
      }
      obsHost.appendChild(dataTable(observations, {
        columns: ['severity', 'masvs', 'check', 'detail'],
        onRow: (r) => out.set(r, 'observation'),
      }));
    }

    return page;
  },
};
