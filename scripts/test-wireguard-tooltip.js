const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('app/wireguard_overview.php', 'utf8');
const match = source.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(match, 'WireGuard overview script missing');
const js = match[1]
  .replace(/const configuredFirewalls = <\?=[\s\S]*?\?>;/, 'const configuredFirewalls = [];')
  .replace(/const csrfToken = <\?=[\s\S]*?\?>;/, 'const csrfToken = "test";');
new Function(js);

async function check(status, left, right, expectedAction) {
  const elements = {};
  for (const id of ['wg-overview-list', 'wg-overview-summary', 'wg-overview-error', 'refresh-links']) {
    elements[id] = {
      innerHTML: '', textContent: '', disabled: false,
      classList: { add() {}, remove() {} },
      addEventListener() {},
      querySelectorAll() { return []; }
    };
  }
  const connection = {
    status,
    local: { firewall_id: 1, firewall_name: 'Kryszon', client_uuid: 'uuid1',
             client_name: 'peer-left', enabled: left, expected_peer_key: 'key1' },
    remote: { firewall_id: 2, firewall_name: 'PlanAG', client_uuid: 'uuid2',
              client_name: 'peer-right', enabled: right, expected_peer_key: 'key2' }
  };
  const doc = {
    getElementById(id) { return elements[id]; },
    createElement() {
      return {
        _value: '',
        set textContent(value) { this._value = String(value); },
        get innerHTML() { return this._value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;'); }
      };
    }
  };
  const context = {
    document: doc,
    window: { setTimeout() {} },
    fetch: async () => ({ ok: true, text: async () => JSON.stringify({
      ok: true, connections: [connection], errors: [], cache: {}
    }) }),
    URLSearchParams, console,
  };
  vm.runInNewContext(js, context);
  for (let i=0; i<10; i++) await new Promise(resolve => setImmediate(resolve));
  const html = elements['wg-overview-list'].innerHTML;
  assert.ok(html.includes('title="' + expectedAction), status + ': action tooltip missing');
  assert.ok(html.includes('aria-label="' + expectedAction), status + ': accessible action label missing');
  if (status === 'partial') {
    assert.ok(html.includes('Kryszon: ' + (left ? 'enabled' : 'disabled')),
      'Left partial status missing');
    assert.ok(html.includes('PlanAG: ' + (right ? 'enabled' : 'disabled')),
      'Right partial status missing');
    assert.ok(html.includes('class="wg-partial-detail"'),
      'Partial status should also be visible without hover');
  } else {
    assert.ok(!html.includes('class="wg-partial-detail"'),
      'Side-by-side partial status rendered when both endpoints agree');
  }
}
(async () => {
  await check('enabled', true, true, 'Click to disable');
  await check('disabled', false, false, 'Click to enable');
  await check('partial', true, false, 'Click to enable');
  await check('partial', false, true, 'Click to enable');
  console.log('PASS: WireGuard action hints, accessibility and both partial-side combinations');
})().catch(err => { console.error(err); process.exitCode = 1; });
