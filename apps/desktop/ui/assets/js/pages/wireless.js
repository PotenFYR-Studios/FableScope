import { invoke } from '../core/bridge.js';
import { el, icon } from '../core/dom.js';
import { pageHeader, card, button, textField, areaField, dataTable, run, resultPanel, empty, badge, checkField, toast, openDrawer, closeDrawer } from '../core/ui.js';

export default {
  id: 'wireless',
  title: 'Wireless',
  group: 'Specialist',
  icon: 'wifi',
  subtitle: 'Capture analysis and audit planning for 802.11 assessments — hardware and authorization gated.',

  render() {
    const page = el('div.page');
    const out = resultPanel({ title: 'Wireless output', hint: 'Parse captures or build an audit plan' });

    page.appendChild(pageHeader({
      eyebrow: 'specialist · hardware gated',
      title: 'Wireless assessment',
      sub: 'FableScope parses captures you already collected and builds the audit command. Radio capture and hash cracking run outside the app, under your authorization and on your hardware.',
      actions: [button({ label: 'Capability matrix', icon: 'cpu', onClick: () => act(() => invoke('wifi_capabilities'), 'Capabilities') })],
    }));

    const capsHost = el('div.card-body.tight');
    page.appendChild(card({
      title: 'Capability matrix', desc: 'What is available on this build and platform', icon: 'wifi', span: 'col-12',
      actions: button({ label: 'Load', icon: 'refresh', size: 'sm', onClick: () => act(() => invoke('wifi_capabilities'), 'Capabilities') }),
      body: capsHost,
    }));

    const captures = areaField({
      label: 'Capture material (Hashcat 22000)',
      placeholder: 'WPA*02*...\nWPA*01*...',
      rows: 8,
      hint: 'One line per handshake / PMKID. hcxtools output pastes directly.',
    });

    const parseCard = card({
      title: 'Parse captures', desc: 'Normalised SSID, BSSID, type and client records', icon: 'radio', span: 'col-7', beam: true,
      body: el('div.card-body', {}, captures,
        el('div.btn-row', {},
          button({ label: 'Parse', icon: 'play', variant: 'primary', shimmer: true, onClick: async () => {
            const res = await act(() => invoke('wifi_parse_captures', { text: captures.value }), 'Parse captures');
            if (Array.isArray(res)) {
              parseHost.innerHTML = '';
              parseHost.appendChild(dataTable(res));
            }
          } }),
          button({ label: 'Build plan', icon: 'shield', onClick: () => buildPlan() }),
        ),
      ),
    });

    const parseHost = el('div.card-body.tight');
    const parsedCard = card({
      title: 'Parsed records', desc: 'Captures recognised in the current input', icon: 'database', span: 'col-5',
      body: parseHost,
    });
    parseHost.appendChild(empty({ icon: 'radio', title: 'Nothing parsed yet', desc: 'Paste capture lines and press Parse.' }));

    page.appendChild(el('div.bento', {}, parseCard, parsedCard));
    page.appendChild(out.node);

    async function act(fn, label) {
      const res = await run(fn, out, { label });
      if (label === 'Capabilities' && Array.isArray(res)) paintCaps(res);
      return res;
    }

    function paintCaps(rows) {
      capsHost.innerHTML = '';
      capsHost.appendChild(dataTable(rows, { onRow: (r) => out.set(r, 'capability') }));
    }

    function buildPlan() {
      const hashFile = textField({ label: 'Hash file path', value: 'captures.22000', hint: 'Path the external tool will read.' });
      const wordlist = textField({ label: 'Wordlist', value: 'rockyou.txt' });
      const authorized = checkField({ label: 'I am authorized to test this network', checked: false });
      const drawer = openDrawer({
        title: 'Build audit plan',
        sub: 'Command construction only — execution stays with you.',
        body: el('div.form-stack', {}, hashFile, wordlist, authorized,
          el('p.faint', { style: { fontSize: '11px' }, text: 'The plan lists the exact Hashcat invocation, capture inventory and risk notes. FableScope does not launch it.' })),
        foot: [
          el('span.spacer'),
          button({ label: 'Cancel', onClick: closeDrawer }),
          button({
            label: 'Build plan', icon: 'play', variant: 'primary',
            onClick: async () => {
              if (!authorized.value) { toast({ type: 'err', title: 'Authorization required', msg: 'Tick the authorization attestation to continue.' }); return; }
              const parsed = await invoke('wifi_parse_captures', { text: captures.value }).catch(() => []);
              await run(() => invoke('wifi_plan_audit', {
                capturesJson: JSON.stringify(parsed || []),
                hashFile: hashFile.value,
                wordlist: wordlist.value,
                authorized: true,
              }), out, { label: 'Audit plan', success: 'Plan built' });
              closeDrawer();
            },
          }),
        ],
      });
      return drawer;
    }

    act(() => invoke('wifi_capabilities'), 'Capabilities');
    return page;
  },
};
