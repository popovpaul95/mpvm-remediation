import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import fs from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../../background.js', import.meta.url), 'utf8');
const coordinator = fs.readFileSync(new URL('../../queue-background.js', import.meta.url), 'utf8');
const origin = 'https://vm.example:8443';
const offscreenUrl = 'chrome-extension://extension/queue-offscreen.html';
const settings = { servers: [{ host: 'vm.example', port: '8443', token: 'fixture-secret' }] };
const view = (tabId = 1, url = 'https://vm.example/mpx/assets') => ({ id: 'extension', frameId: 0, url, tab: { id: tabId } });
const calculator = { id: 'extension', url: offscreenUrl };
const queue = name => ({ scope: 'softs', minScore: 0, limit: 50, totalGroups: 1, pdql: 'PDQL', groups: [{ soft: name }], products: [] });

function worker({ memory = {}, sync = structuredClone(settings), now = new Date(2026, 11, 9, 15).getTime(), createDocument = async () => {} } = {}) {
  let time = now, listen, alarm, startup, storageChanged, offscreen = false;
  const requests = [], alarms = new Map(), documents = [];
  class TestDate extends Date {
    constructor(...args) { super(...(args.length ? args : [time])); }
    static now() { return time; }
  }
  const context = vm.createContext({
    URL, URLSearchParams, TextEncoder, AbortSignal, Date: TestDate, crypto: webcrypto,
    chrome: {
      runtime: {
        id: 'extension',
        getURL: path => `chrome-extension://extension/${path}`,
        onMessage: { addListener: fn => { listen = fn; } },
        onStartup: { addListener: fn => { startup = fn; } },
        getContexts: async () => offscreen ? [{}] : [],
        sendMessage: async message => { requests.push(structuredClone(message)); return { accepted: true }; },
      },
      offscreen: { createDocument: async config => { documents.push(structuredClone(config)); await createDocument(); offscreen = true; } },
      alarms: {
        get: async name => alarms.get(name),
        create: async (name, value) => { alarms.set(name, { name, ...value }); },
        clear: async name => alarms.delete(name),
        onAlarm: { addListener: fn => { alarm = fn; } },
      },
      storage: {
        onChanged: { addListener: fn => { storageChanged = fn; } },
        sync: { get: async keys => structuredClone(Object.fromEntries(keys.map(key => [key, sync[key]]))) },
        local: {
          get: (keys, cb) => cb(structuredClone(Object.fromEntries(keys.map(key => [key, memory[key]])))),
          set: (data, cb) => { Object.assign(memory, structuredClone(data)); cb(); },
        },
      },
    },
    importScripts: path => {
      assert.equal(path, 'queue-background.js');
      vm.runInContext(coordinator, context);
    },
  });
  vm.runInContext(source, context);
  const dispatch = (msg, sender) => new Promise(resolve => listen(msg, sender, resolve)).then(structuredClone);
  return {
    memory, sync, requests, alarms, documents,
    advance: ms => { time += ms; },
    setTime: (day, hour, minute = 0) => { time = new Date(2026, 11, day, hour, minute).getTime(); },
    now: () => time,
    tick: () => alarm({ name: 'vr-exact-queue-refresh' }),
    startup: () => startup(),
    setSettings: config => {
      const oldValue = memory.vr_settings;
      memory.vr_settings = config;
      return storageChanged({ vr_settings: { oldValue, newValue: config } }, 'local');
    },
    call: (op, sender = view(), params = {}) => dispatch({ type: 'ext', op: 'queue-' + op, params }, sender),
    finish: (job, payload, sender = calculator) => dispatch({ type: 'vr-queue-result', id: job.id, origin: job.origin, ...payload }, sender),
  };
}

test('Одинаковые вкладки получают один запуск, а снимок остаётся видимым при обновлении', async () => {
  const h = worker();
  await h.call('state', view(1), { version: '28.1.3' });
  const [first, second] = await Promise.all([
    h.call('start', view(1), { version: '28.1.3', origin: 'https://attacker.example', token: 'untrusted' }),
    h.call('start', view(2)),
  ]);
  assert.equal(first.ok, true);
  assert.equal(second.result.key, first.result.key);
  assert.equal(first.result.running, true);
  assert.equal(second.result.running, true);
  assert.equal(h.requests.length, 1);
  assert.equal(h.documents.length, 1);
  const job = h.requests[0];
  assert.equal(job.origin, origin);
  assert.equal(job.token, 'fixture-secret');
  assert.equal(job.version, '28.1.3');
  assert.match(first.result.key, /^vr_exact_queue_[a-f0-9]{64}$/);
  assert.doesNotMatch(JSON.stringify(h.memory), /fixture-secret|untrusted|attacker/);
  assert.equal((await h.finish(job, { queue: queue('подмена') }, view())).result, false);
  assert.equal((await h.finish(job, { queue: queue('исходный результат') })).result, true);
  const saved = (await h.call('state', view(2))).result.snapshot;
  assert.equal(saved.ts, h.now());
  assert.equal(saved.queue.groups[0].soft, 'исходный результат');
  const refreshing = (await h.call('start', view(3))).result;
  assert.equal(refreshing.running, true);
  assert.deepEqual(refreshing.snapshot, saved);
  await h.advance(500);
  await h.finish(h.requests[1], { queue: queue('новый результат') });
  assert.equal((await h.call('state')).result.snapshot.ts, saved.ts + 500);
  assert.equal((await h.call('start', view(1, 'https://uncfg.example/mpx/assets'))).ok, false);
});

test('После таймаута снимок и общая пауза сохраняются через перезапуск координатора', async () => {
  const h = worker();
  await h.call('start');
  await h.finish(h.requests[0], { queue: queue('последний результат') });
  await h.call('start');
  h.advance(5 * 60_000);
  await h.finish(h.requests[1], { error: 'MP VM не вернул ответ', timeout: true });
  const restarted = worker({ memory: h.memory, sync: h.sync, now: h.now() });
  const paused = (await restarted.call('start', view(2))).result;
  assert.equal(paused.running, false);
  assert.equal(paused.retryAt, restarted.now() + 30 * 60_000);
  assert.equal(paused.snapshot.queue.groups[0].soft, 'последний результат');
  assert.match(paused.error, /не вернул ответ/);
  assert.equal(restarted.requests.length, 0);
  restarted.advance(30 * 60_000);
  assert.equal((await restarted.call('start')).result.running, true);
  assert.equal(restarted.requests.length, 1);
});

test('Перезапуск сохраняет блокировку незавершённого запроса и отклоняет опоздавший результат', async () => {
  const h = worker();
  await h.call('start');
  const job = h.requests[0];
  const restarted = worker({ memory: h.memory, sync: h.sync, now: h.now() });
  assert.equal((await restarted.call('start')).result.running, true);
  assert.equal(restarted.requests.length, 0);
  restarted.advance(5 * 60_000 + 10_001);
  const state = (await restarted.call('state')).result;
  assert.equal(state.running, false);
  assert.equal(state.retryAt, job.deadline + 30 * 60_000);
  assert.equal((await restarted.finish(job, { queue: queue('слишком поздно') })).result, false);
  assert.equal((await restarted.call('state')).result.snapshot, null);
});

test('Тихое окно запускает фоновый расчёт один раз, с учётом свежести и сна Chrome', async () => {
  const h = worker();
  await h.call('state', view(1), { version: '28.1.3' });
  await h.tick();
  assert.equal(h.requests.length, 0);
  h.setTime(10, 4, 20);
  await h.tick();
  assert.equal(h.requests.length, 0);
  h.setTime(11, 2);
  await Promise.all([h.tick(), h.tick(), h.startup()]);
  assert.equal(h.requests.length, 1);
  assert.equal(h.requests[0].version, '28.1.3');
  assert.equal(h.alarms.size, 1);
  await h.finish(h.requests[0], { error: 'Остановка', timeout: true });
  h.setTime(11, 3);
  await h.tick();
  assert.equal(h.requests.length, 1);
  h.setTime(12, 2, 30);
  await h.call('start');
  await h.finish(h.requests[1], { queue: queue('свежий снимок') });
  h.setTime(12, 3);
  await h.tick();
  assert.equal(h.requests.length, 2);
  h.setTime(13, 3, 58);
  await h.tick();
  assert.equal(h.requests.length, 3);
  assert.equal(h.requests[2].deadline, new Date(2026, 11, 13, 4).getTime());
  await h.finish(h.requests[2], { queue: queue('короткий запуск') });
  h.setTime(14, 2);
  await h.setSettings({ queueAutoEnabled: false });
  await h.tick();
  assert.equal(h.requests.length, 3);
  assert.equal(h.alarms.size, 0);
});

test('После запуска Chrome тихое окно пропускает сохранённый стенд 27.6 и обновляет 28.x', async () => {
  const sync = { servers: [...settings.servers, { host: 'legacy.example', port: '', token: 'legacy-fixture' }] };
  const h = worker({ sync });
  const legacyView = view(2, 'https://legacy.example/#/assets');
  const { result: legacy } = await h.call('state', legacyView, { version: '28.0' });
  await h.call('state', view(1), { version: '28.1.3' });
  // Имитируем запись о 27.6, сохранённую до проверки совместимости.
  h.memory.vr_queue_registered_origins['legacy.example'].version = '27.6.33103';
  const restarted = worker({ memory: h.memory, sync, now: new Date(2026, 11, 10, 2).getTime() });
  await restarted.startup();
  assert.deepEqual(restarted.requests.map(job => [job.origin, job.version]), [[origin, '28.1.3']]);
  assert.equal(restarted.memory[legacy.key], undefined);
});

test('Будильник срабатывает на границе короткого окна и переустанавливается при настройке', async () => {
  const h = worker();
  await h.call('state');
  h.setTime(10, 1, 49);
  await h.setSettings({ queueQuietStart: '02:02', queueQuietEnd: '02:04' });
  const alarmName = 'vr-exact-queue-refresh';
  assert.equal(h.alarms.size, 1);
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 10, 2, 2).getTime());
  assert.equal(h.requests.length, 0);
  h.setTime(10, 2, 2);
  await h.tick();
  assert.equal(h.requests.length, 1);
  assert.equal(h.requests[0].deadline, new Date(2026, 11, 10, 2, 4).getTime());
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 11, 2, 2).getTime());
  await h.setSettings({ queueQuietStart: '02:01', queueQuietEnd: '02:03' });
  assert.equal(h.requests.length, 1);
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 11, 2, 1).getTime());
});

test('Короткое окно через полночь держит свою дату и после сна не запускает пропущенную работу', async () => {
  const h = worker();
  await h.call('state');
  h.setTime(10, 23, 55);
  await h.setSettings({ queueQuietStart: '23:58', queueQuietEnd: '00:01' });
  const alarmName = 'vr-exact-queue-refresh';
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 10, 23, 58).getTime());
  h.setTime(11, 0);
  await h.tick();
  assert.equal(h.requests.length, 1);
  assert.equal(h.requests[0].deadline, new Date(2026, 11, 11, 0, 1).getTime());
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 11, 23, 58).getTime());
  h.setTime(12, 0, 2);
  await h.tick();
  assert.equal(h.requests.length, 1);
  assert.equal(h.alarms.get(alarmName).when, new Date(2026, 11, 12, 23, 58).getTime());
});

test('Ручной таймаут в тихом окне не приводит к фоновому дублю после паузы', async () => {
  const h = worker();
  h.setTime(10, 2, 1);
  await h.call('start');
  await h.finish(h.requests[0], { error: 'Таймаут', timeout: true });
  h.setTime(10, 3);
  await h.tick();
  assert.equal(h.requests.length, 1);
  h.setTime(11, 2);
  await h.tick();
  assert.equal(h.requests.length, 2);
});

test('Ручной запуск у окончания короткого окна получает полные пять минут', async () => {
  const h = worker();
  await h.call('state');
  await h.setSettings({ queueQuietStart: '02:00', queueQuietEnd: '02:04' });
  h.setTime(10, 2, 3);
  await h.call('start');
  assert.equal(h.requests[0].deadline, new Date(2026, 11, 10, 2, 8).getTime());
});

test('Отключение автообновления до отправки отменяет запуск и освобождает окно', async () => {
  let release, notify;
  const creating = new Promise(resolve => { notify = resolve; });
  const ready = new Promise(resolve => { release = resolve; });
  const h = worker({ createDocument: () => { notify(); return ready; } });
  await h.startup();
  const { result: { key } } = await h.call('state');
  const snapshot = { ts: h.now(), queue: queue('Предыдущий топ') };
  h.memory[key] = { snapshot, lastWindow: '2026-12-9' };
  h.setTime(10, 2, 1);
  const starting = h.tick();
  await creating;
  const disabling = h.setSettings({ queueAutoEnabled: false });
  release();
  await Promise.all([starting, disabling]);
  assert.equal(h.requests.length, 0);
  const { result } = await h.call('state');
  assert.equal(result.running, false);
  assert.equal(result.retryAt, 0);
  assert.deepEqual(result.snapshot, snapshot);
  assert.equal(h.memory[key].lastWindow, '2026-12-9');
  await h.setSettings({ queueAutoEnabled: true });
  assert.equal(h.requests.length, 1);
});

test('У разных учётных данных разные снимки, старый результат не применяется после смены токена', async () => {
  const h = worker();
  const first = (await h.call('start')).result;
  const job = h.requests[0];
  h.sync.servers[0].token = 'new-fixture-secret';
  assert.equal((await h.finish(job, { queue: queue('другой токен') })).result, false);
  h.setTime(10, 2);
  await h.tick();
  assert.equal(h.requests.length, 1);
  const second = (await h.call('state')).result;
  assert.notEqual(first.key, second.key);
  assert.equal(second.snapshot, null);
  await h.tick();
  assert.equal(h.requests.length, 2);
  assert.equal(h.requests[1].token, 'new-fixture-secret');
  assert.doesNotMatch(JSON.stringify(h.memory), /fixture-secret/);
});
