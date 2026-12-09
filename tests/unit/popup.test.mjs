import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { setImmediate } from 'node:timers/promises';

const source = fs.readFileSync(new URL('../../popup.js', import.meta.url), 'utf8');

function loadPopup({ host, port = '', tabs = [], saveError }) {
  const requests = [];
  const removed = [];
  const fields = {
    '[data-k=host]': { value: host, parentElement: {} },
    '[data-k=port]': { value: port, parentElement: {} },
    '[data-k=token]': { value: 'popup_test_token', parentElement: {} },
    '.srv-title': {}, '.test': {}, '.del': {}, '.srv-badge': {}, '.srv-st': {},
  };
  const block = { dataset: {}, querySelector: selector => fields[selector] };
  const elements = {
    servers: { querySelectorAll: () => [block] },
    st: {},
    add: { addEventListener() {} },
    save: { addEventListener() {} },
  };
  const ctx = {
    URL, AbortSignal, clearTimeout,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    document: { documentElement: { style: {} }, getElementById: id => elements[id] },
    chrome: {
      runtime: {},
      storage: {
        sync: {
          get: (_, done) => done({}),
          set: (_, done) => {
            if (saveError) ctx.chrome.runtime.lastError = { message: saveError };
            done();
            delete ctx.chrome.runtime.lastError;
          },
          remove: (keys, done) => { removed.push(...keys); done(); },
        },
        local: { get() {}, remove: key => { removed.push(key); } },
      },
      tabs: { query: (query, done) => done(query.currentWindow ? tabs.filter(tab => tab.currentWindow && tab.active) : tabs) },
    },
    fetch: async (url, opts) => {
      requests.push({ url, auth: opts.headers.Authorization });
      return { ok: true, json: async () => ({ productVersion: '28.1.0' }) };
    },
  };
  vm.runInNewContext(source, ctx, { filename: 'popup.js' });
  return {
    requests, removed, status: fields['.srv-st'], globalStatus: elements.st,
    async check() { ctx.testServer(block); await setImmediate(); },
  };
}

test('Popup: порт открытой HTTPS-вкладки наследуется, явно заданный порт имеет приоритет', async () => {
  const tabs = [
    { id: 1, url: 'https://mp.test:7443/mpx/assets', active: true, discarded: true },
    { id: 2, url: 'https://other.test:9443/mpx/assets', active: true },
    { id: 3, url: 'https://mp.test:6443/mpx/assets', active: true },
    { id: 4, url: 'https://mp.test:8443/mpx/assets', active: true, currentWindow: true },
  ];
  for (const port of ['', '9443']) {
    const popup = loadPopup({ host: 'mp.test', port, tabs });
    await popup.check();
    assert.deepEqual(popup.requests, [{
      url: `https://mp.test:${port || '8443'}/api/deployment_configuration/v1/system_info`,
      auth: 'Bearer popup_test_token',
    }]);
    assert.equal(popup.status.textContent, 'Подключено: MaxPatrol VM 28.1.0');
  }
});

test('Popup: ошибочный адрес останавливает проверку и показывает сообщение', async () => {
  const popup = loadPopup({ host: 'bad host' });
  await popup.check();
  assert.deepEqual(popup.requests, []);
  assert.equal(popup.status.className, 'srv-st err');
  assert.match(popup.status.textContent, /проверьте адрес сервера/);
});

test('Popup: сбой сохранения не удаляет старые настройки и черновик', async () => {
  const popup = loadPopup({ host: 'mp.test', saveError: 'QUOTA_BYTES_PER_ITEM' });
  await popup.check();
  assert.deepEqual(popup.requests, []);
  assert.deepEqual(popup.removed, []);
  assert.match(popup.globalStatus.textContent, /Не удалось сохранить настройки/);
});
