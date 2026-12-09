import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadVR } from './_load.mjs';
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
const query = { pdql: 'select(@Host)', limit: 500 };

test('Выборки: одновременные клики объединяются, повторный клик читает минутный снимок', async () => {
  const { VR, ctx } = loadVR(); let time = 1000, calls = 0; ctx.Date = { now: () => time };
  const pending = deferred(); VR.pdql = () => { calls++; return pending.promise; };
  const a = VR.drill(query), b = VR.drill(query);
  assert.equal(calls, 1);
  pending.resolve({ records: [{ '@Host': { id: 'h', name: 'Узел' }, N: 7 }] });
  const [x, y] = await Promise.all([a, b]); assert.equal(x, y);
  assert.equal(x.items[0].host, 'Узел'); assert.equal(x.cached, false);
  time += 59999;
  assert.equal((await VR.drill(query)).cached, true); assert.equal(calls, 1);
  time++;
  assert.equal((await VR.drill(query)).cached, false); assert.equal(calls, 2);
  await VR.drill({ ...query, fresh: true }); assert.equal(calls, 3);
  await VR.drill({ ...query, limit: 1 }); assert.equal(calls, 4);
});

test('Выборки: ошибка не кэшируется и не удаляет более новый запрос', async () => {
  const { VR } = loadVR(); const old = deferred(), current = deferred(); let calls = 0;
  VR.pdql = () => ++calls === 1 ? old.promise : current.promise;
  const failed = assert.rejects(VR.drill(query), /offline/);
  const fresh = VR.drill({ ...query, fresh: true });
  old.reject(new Error('offline')); await failed;
  const joined = VR.drill(query); assert.equal(calls, 2);
  current.resolve({ records: [] }); await Promise.all([fresh, joined]);
  VR.clearDrillCache();
  VR.pdql = async () => { throw new Error('offline'); };
  await assert.rejects(VR.drill(query), /offline/);
  VR.pdql = async () => ({ records: [] });
  assert.equal((await VR.drill(query)).cached, false);
});

test('Выборки: смена токена и сервера изолирует данные, вытеснение ограничивает память', async () => {
  const { VR } = loadVR(); let cfg = { host: 'one', token: 'first' }, calls = 0;
  VR.config = () => cfg; VR.pdql = async () => { calls++; return { records: [] }; };
  await VR.drill(query);
  cfg = { ...cfg, token: 'second' }; await VR.drill(query);
  cfg = { ...cfg, host: 'two' }; await VR.drill(query); assert.equal(calls, 3);
  for (let i = 0; i < 16; i++) await VR.drill({ pdql: `query-${i}` });
  await VR.drill(query); assert.equal(calls, 20);
});

test('Выборки: сброс во время запроса не даёт позднему ответу восстановить снимок', async () => {
  const { VR } = loadVR(); let calls = 0; const pending = deferred();
  VR.pdql = () => { calls++; return pending.promise; };
  const old = VR.drill(query); VR.clearDrillCache();
  pending.resolve({ records: [] }); await old;
  await VR.drill(query); assert.equal(calls, 2);
});

test('Выборки: читающий POST сохраняет снимок, записи сбрасывают его и при ошибке', async () => {
  const { VR, ctx } = loadVR(); await VR.loadConfig(); let calls = 0;
  VR.pdql = async () => { calls++; return { records: [] }; };
  ctx.fetch = async () => ({ ok: true, headers: { get: () => 'application/json' }, text: async () => '{}' });
  await VR.drill(query);
  await VR.raw.post('/api/assets_temporal_readmodel/v1/assets_grid', {});
  await VR.drill(query); assert.equal(calls, 1);
  for (const method of ['post', 'put', 'del']) {
    await VR.raw[method]('/write', {});
    await VR.drill(query);
  }
  assert.equal(calls, 4);
  ctx.fetch = async () => { throw new Error('offline'); };
  await assert.rejects(VR.raw.post('/write', {}));
  await VR.drill(query); assert.equal(calls, 5);
});

test('Выборки: завершение фоновой смены статуса сбрасывает снимки, появившиеся во время опроса', async () => {
  const { VR } = loadVR(); let calls = 0;
  VR.pdql = async () => { calls++; return { records: [] }; };
  VR.post = async () => ({ operationId: 'op' });
  VR.get = async () => {
    await VR.drill(query);
    return { totalCount: 1, succeedCount: 1, failedCount: 0 };
  };
  const result = await VR.changeStatus({ ids: ['id'], command: 'SwitchToInProgressStateCommand' });
  assert.equal(result.done, true);
  await VR.drill(query); assert.equal(calls, 2);
});

test('Выборки: запись сбрасывает и снимок, полученный пока сервер выполнял изменение', async () => {
  const { VR, ctx } = loadVR(); await VR.loadConfig(); let calls = 0;
  const write = deferred();
  ctx.fetch = () => write.promise;
  VR.pdql = async () => { calls++; return { records: [] }; };
  const mutation = VR.raw.put('/write', {});
  await VR.drill(query);
  write.resolve({ ok: true, headers: { get: () => 'application/json' }, text: async () => '{}' });
  await mutation;
  await VR.drill(query); assert.equal(calls, 2);
});

test('Страницы выборки: PDQL и транспорт ограничены, смещения изолированы в кэше', async () => {
  const { VR, calls } = loadVR();
  const pdql = 'select(@Host) | sort(@Host asc)';
  await VR.drill({ pdql });
  await VR.drill({ pdql, offset: 50 });
  const third = await VR.drill({ pdql: `${pdql} | limit(120)`, offset: 100 });
  await VR.drill({ pdql: `${pdql} | limit(120)`, offset: 120 });
  await VR.drill({ pdql, offset: 50 });
  assert.deepEqual(calls.pdql, [
    { pdql: `${pdql} | limit(50)`, limit: 50, offset: 0 },
    { pdql: `${pdql} | limit(100)`, limit: 50, offset: 50 },
    { pdql: `${pdql} | limit(120)`, limit: 20, offset: 100 },
  ]);
  assert.equal(third.pdql, `${pdql} | limit(120)`);
  assert.equal(third.truncated, false);
});
