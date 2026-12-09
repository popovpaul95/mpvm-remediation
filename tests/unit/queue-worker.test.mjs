import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { loadVR } from './_load.mjs';

const source = fs.readFileSync(new URL('../../queue-worker.js', import.meta.url), 'utf8');
const offscreen = fs.readFileSync(new URL('../../queue-offscreen.js', import.meta.url), 'utf8');
const grid = '/api/assets_temporal_readmodel/v1/assets_grid';
const origin = 'https://mp.test:4443';

function runQueueWorker(fetch, overrides = {}) {
  return new Promise(resolve => {
    const self = { postMessage: result => resolve(structuredClone(result)) };
    vm.runInNewContext(source, {
      self, fetch, AbortSignal, URLSearchParams,
      setTimeout: fn => queueMicrotask(fn),
    });
    self.onmessage({ data: {
      origin, token: 'test-pat', deadline: Date.now() + 2000,
      pdql: 'select(Host) | limit(50)', limit: 50, offset: 0, ...overrides,
    } });
  });
}

const response = (data, status = 200) => ({ status, ok: status < 300, json: async () => data });

test('точная фоновая очередь запрашивает 50 строк с текущим токеном и дожидается результата 404', async () => {
  const { VR, calls } = loadVR();
  const requests = [];
  const pdql = async (statement, limit, offset) => {
    const result = await runQueueWorker(async (url, opts) => {
      requests.push({ url: new URL(url), ...opts });
      if (opts.method === 'POST') return response({ token: 'pdql + / &' });
      if (requests.length === 2) return response(null, 404);
      return response({ records: [
        { Soft: 'constructor', Ver: '1', N: 1, Trend: 1, Crit: 1, High: 1, Hosts: 1 },
        { Soft: '__proto__', Ver: '2', N: 1, Hosts: 1 },
      ] });
    }, { pdql: statement, limit, offset });
    assert.equal(result.ok, true);
    return result.data;
  };
  const result = await VR.queue({}, { pdql, product: { major: 28, minor: 1 } });
  assert.equal(calls.pdql.length, 0);
  assert.equal(result.hostIds, undefined);
  assert.equal(result.limit, 50);
  assert.deepEqual(Array.from(result.groups, row => [row.soft, row.risk]), [['constructor', 15], ['__proto__', 1]]);
  assert.equal(result.products.length, 2);
  assert.equal(requests.length, 3);
  assert.equal(requests[0].url.pathname, grid);
  assert.match(JSON.parse(requests[0].body).pdql, /sort\(Risk desc, Soft asc, Ver asc\) \| limit\(50\)$/);
  for (const request of requests) {
    assert.equal(request.url.origin, origin);
    assert.equal(request.credentials, 'omit');
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers.Authorization, 'Bearer test-pat');
  }
  assert.equal(requests[2].url.pathname, `${grid}/data`);
  assert.deepEqual([...requests[2].url.searchParams], [['pdqlToken', 'pdql + / &'], ['offset', '0'], ['limit', '50']]);
});

test('HTTP 504 и истёкший срок помечают расчёт как таймаут', async () => {
  const serverTimeout = await runQueueWorker(async url => new URL(url).pathname === grid
    ? response({ token: 'job' }) : response(null, 504));
  assert.equal(serverTimeout.timeout, true);
  assert.match(serverTimeout.error, /за отведённое время/);
  const expired = await runQueueWorker(() => assert.fail('Истёкший запрос не должен обращаться к стенду'), { deadline: Date.now() - 1 });
  assert.equal(expired.timeout, true);
  const badGateway = await runQueueWorker(async () => response(null, 502));
  assert.equal(badGateway.timeout, false);
  assert.match(badGateway.error, /502/);
});

test('отсутствие результата и неверный лимит завершаются ошибкой без снимка', async () => {
  const broken = await runQueueWorker(async url => new URL(url).pathname === grid
    ? response({ token: 'job' }) : response({ records: [null] }));
  assert.equal(broken.ok, false);
  assert.equal(broken.timeout, false);
  assert.match(broken.error, /некорректный список/);
  const wrongLimit = await runQueueWorker(() => assert.fail('Неверный лимит не должен запускать расчёт'), { limit: 2000 });
  assert.equal(wrongLimit.ok, false);
});

test('offscreen принимает команду своего SW и читает объектное значение агрегата через VR.rowVal', async () => {
  const { ctx } = loadVR();
  const extension = 'chrome-extension://test/';
  let listen, deliver;
  let workerCount = 0;
  let records = [{ Soft: 'Объект', Ver: '1', N: { value: '2' } }];
  ctx.chrome.runtime.id = 'test';
  ctx.chrome.runtime.getURL = path => extension + path;
  ctx.chrome.runtime.onMessage.addListener = fn => { listen = fn; };
  ctx.chrome.runtime.sendMessage = message => deliver(structuredClone(message));
  ctx.Worker = class {
    constructor() { workerCount++; }
    postMessage() {
      queueMicrotask(() => this.onmessage({ data: {
        ok: true, data: { records },
      } }));
    }
    terminate() {}
  };
  vm.runInContext(offscreen, ctx);
  const command = { type: 'vr-queue-work', id: 'test', origin, token: 'token', deadline: Date.now() + 2000 };
  listen(command, { id: 'test', url: `${extension}popup.js` }, () => assert.fail('Команда popup принята'));
  listen(command, { id: 'test', url: `${extension}background.js`, tab: {} }, () => assert.fail('Команда вкладки принята'));
  assert.equal(workerCount, 0);
  const delivered = new Promise(resolve => { deliver = resolve; });
  listen(command, { id: 'test', url: `${extension}background.js` }, ack => assert.equal(ack.accepted, true));
  const result = await delivered;
  assert.equal(result.type, 'vr-queue-result');
  assert.equal(result.queue.groups[0].n, 2);
  assert.equal(workerCount, 1);

  records = [{ Ver: '1', N: 2 }];
  const incomplete = new Promise(resolve => { deliver = resolve; });
  listen({ ...command, id: 'incomplete' }, { id: 'test', url: `${extension}background.js` }, ack => assert.equal(ack.accepted, true));
  const rejected = await incomplete;
  assert.match(rejected.error, /неполные данные/);
  assert.equal(Object.hasOwn(rejected, 'queue'), false);

  records = [];
  const empty = new Promise(resolve => { deliver = resolve; });
  listen({ ...command, id: 'empty' }, { id: 'test', url: `${extension}background.js` }, ack => assert.equal(ack.accepted, true));
  assert.deepEqual((await empty).queue.groups, []);
});
