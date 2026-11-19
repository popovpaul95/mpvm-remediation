import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { loadVR, ROOT } from './_load.mjs';

function deadlines(ctx) {
  const pending = [];
  ctx.AbortSignal = { timeout: ms => { const controller = new AbortController(); pending.push({ ms, controller }); return controller.signal; } };
  return pending;
}
const stalled = signal => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
const tick = () => new Promise(resolve => setImmediate(resolve));

test('API: зависшие заголовки и тело ответа прерываются; запись не повторяется', async () => {
  for (const body of [false, true]) {
    const { VR, ctx } = loadVR(); await VR.loadConfig(); const timers = deadlines(ctx); let requests = 0;
    ctx.fetch = async (_, { signal }) => { requests++; return body ? { text: () => stalled(signal) } : stalled(signal); };
    const result = assert.rejects(VR.raw.post('/test-write', {}), /60 секунд.*Результат операции неизвестен/);
    await tick(); assert.equal(timers[0].ms, 60000); timers[0].controller.abort(); await result; assert.equal(requests, 1);
  }
});

test('PDQL: зависший запрос data и зависшее тело ограничены общим сроком', async () => {
  for (const body of [false, true]) {
    const { VR, ctx } = loadVR(); await VR.loadConfig(); const timers = deadlines(ctx);
    VR.post = async () => ({ token: 'token' });
    ctx.fetch = async (_, { signal }) => body ? { ok: true, json: () => stalled(signal) } : stalled(signal);
    const result = assert.rejects(VR.raw.pdql('select(@Host)'), /5 минут/);
    await tick(); assert.ok(timers[0].ms <= 300000); timers[0].controller.abort(); await result;
  }
});

test('PDQL: после 404 повторяется чтение того же запроса, успешный ответ сохраняется', async () => {
  const { VR, ctx } = loadVR(); await VR.loadConfig(); deadlines(ctx); let posts = 0, reads = 0;
  VR.post = async () => { posts++; return { token: 'token' }; };
  ctx.fetch = async () => ++reads === 1 ? { ok: false, status: 404 } : { ok: true, json: async () => ({ records: [{ N: 42 }] }) };
  assert.equal((await VR.raw.pdql('select(@Host)')).records[0].N, 42);
  assert.equal(posts, 1); assert.equal(reads, 2);
});

test('API: HTML страницы входа не считается успешными данными', async () => {
  const { VR, ctx } = loadVR(); await VR.loadConfig(); deadlines(ctx);
  ctx.fetch = async () => ({ ok: true, headers: { get: () => 'text/html' }, text: async () => '<html>login</html>' });
  await assert.rejects(VR.raw.get('/test'), /HTML вместо данных/);
});

test('Связь с background: отсутствие callback прекращает ожидание, поздний ответ безопасен', async () => {
  const { VR, ctx } = loadVR(); let callback, timer;
  ctx.setTimeout = fn => { timer = fn; return 1; };
  ctx.chrome.runtime.sendMessage = (_, cb) => { callback = cb; };
  const result = assert.rejects(VR.ext('jira-create', {}), /Результат операции неизвестен/);
  timer(); await result; callback({ ok: true, result: { key: 'TEST-1' } });
});

function background() {
  const memory = {}; let listener;
  const ctx = { console, URL, URLSearchParams, setTimeout, clearTimeout, Blob, FormData, btoa,
    chrome: { storage: { local: { get: (keys, cb) => cb(Object.fromEntries(keys.filter(k => k in memory).map(k => [k, memory[k]]))), set: (data, cb) => { Object.assign(memory, data); cb?.(); } } }, runtime: { onMessage: { addListener: fn => { listener = fn; } } } } };
  const timers = deadlines(ctx); vm.createContext(ctx); vm.runInContext(fs.readFileSync(`${ROOT}/background.js`, 'utf8'), ctx);
  const run = (op, params = {}) => new Promise(resolve => listener({ type: 'ext', op, params }, {}, resolve));
  return { ctx, timers, run, memory };
}

test('Внешний источник: зависшее тело KEV дает явную ошибку, а не бесконечную загрузку', async () => {
  const { ctx, timers, run } = background();
  ctx.fetch = async (_, { signal }) => ({ ok: true, json: () => stalled(signal) });
  const result = run('kev-refresh'); await tick(); timers[0].controller.abort();
  const r = await result; assert.match(r.result.error, /время ожидания/);
});

test('Jira: после таймаута создания запрос не повторяется', async () => {
  const { ctx, timers, run, memory } = background(); memory.vr_settings = { jiraUrl: 'https://jira.test/priority', jiraToken: 'test', jiraAuth: 'bearer' }; let requests = 0;
  ctx.fetch = async (_, { signal }) => { requests++; return stalled(signal); };
  const result = run('jira-create', { summary: 'test', project: 'TEST' }); await tick(); timers[0].controller.abort();
  const r = await result; assert.equal(r.ok, false); assert.match(r.error, /Результат операции неизвестен/); assert.equal(requests, 1);
});

test('PDQL: готовый результат читается сразу, повторные чтения после 404 выдерживают паузу', async () => {
  const { VR, ctx } = loadVR(); await VR.loadConfig();
  VR.post = async () => ({ token: 'token' });
  const events = [];
  ctx.setTimeout = (resolve, ms) => { events.push(ms); resolve(); };
  let tries = 0;
  ctx.fetch = async () => {
    events.push('GET');
    if (++tries < 3) return { ok: false, status: 404 };
    return { ok: true, json: async () => ({ records: [] }) };
  };
  await VR.raw.pdql('select(@Host)');
  assert.deepEqual(events, ['GET', 300, 'GET', 2000, 'GET']);
});
