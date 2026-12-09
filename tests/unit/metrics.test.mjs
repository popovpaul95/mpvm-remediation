import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadVR, deq } from './_load.mjs';
const { VR } = loadVR();
const m = {
  statuses: [{ St: 'new', N: '8' }, { St: 'inProgress', N: '2' }, { St: 'fixed', N: '3' }, { St: 'excluded', N: '2' }],
  slaRows: [
    { Sev: 'critical', Over: '1', Soon: '0', Age: '0-7', N: '4' }, { Sev: 'critical', Over: '0', Soon: '1', Age: '8-30', N: '2' },
    { Sev: 'high', Over: '0', Soon: '0', Age: '90+', N: '3' }, { Sev: 'High', Over: '1', Soon: '1', Age: '31-90', N: '1' },
  ],
  signals: [{ T: true, E: 'True', D: 'False', P: 'true', N: '5' }, { T: 'False', E: false, D: 'True', P: 'False', N: '4,0' }],
  assets: [{ Imp: 'H', Scan: 'Actual', Fresh: 'fresh', N: '3' }, { Imp: 'ND', Scan: 'Obsolete', Fresh: 'stale', N: '1' }, { Imp: '', Scan: 'NeverHappened', Fresh: '30-90', N: '2' }],
  flow: [{ New7: '4', New30: '6', Fixed: '3', Excluded: '2', Total: '15' }],
};
test('показатели обзора: арифметика статусов, сроков, возраста', () => {
  const c = VR.computeMetrics(m);
  assert.equal(c.total, 15); assert.equal(c.open, 10, 'open = total - fixed - excluded');
  assert.equal(c.overdue, 5); assert.equal(c.soon, 2, 'просроченные не считаются истекающими');
  deq(c.bySev.critical, { open: 6, over: 4, soon: 2, ok: 0 });
  deq(c.bySev.high, { open: 4, over: 1, soon: 0, ok: 3 });
  for (const s of Object.keys(c.bySev)) { const b = c.bySev[s]; assert.equal(b.open, b.over + b.soon + b.ok, s); }
  assert.equal(c.critOver, 4); assert.equal(c.critOpen, 6); assert.equal(c.highOver, 1); assert.equal(c.highOpen, 4);
  deq(c.age, { '0-7': 4, '8-30': 2, '31-90': 1, '90+': 3 });
  deq(Object.keys(c.age), VR.ageBuckets());
  assert.equal(c.new7, 4); assert.equal(c.new30, 6); assert.equal(c.fixed, 3); assert.equal(c.excluded, 2);
  assert.equal(c.assets, 6); assert.equal(c.noImp, 3); assert.equal(c.stale, 1); assert.equal(c.obsolete, 3); assert.equal(c.highImp, 3);
});
test('булевы сигналы в любом формате (D12), пустые и битые данные без исключений', () => {
  const c = VR.computeMetrics(m);
  assert.equal(c.trend, 5); assert.equal(c.expl, 5); assert.equal(c.danger, 4); assert.equal(c.patch, 5);
  const e = VR.computeMetrics({});
  assert.equal(e.open, 0); assert.equal(e.overdue, 0); deq(e.bySev, {});
  const bad = VR.computeMetrics({ statuses: { error: 'x' }, slaRows: 'нет', signals: null, assets: 5, flow: undefined });
  assert.equal(bad.total, 0); assert.equal(bad.trend, 0); assert.equal(bad.new30, 0);
});

test('сбой сигналов или сведений об активах не превращается в нулевые показатели', async () => {
  for (const field of ['signals', 'assets']) {
    const { VR } = loadVR({ ext: () => ({ slaCritDays: 1, slaHighDays: 7, slaMedDays: 30, slaLowDays: 90 }) });
    VR.pdql = async q => { if (field === 'signals' ? q.includes('group(St, T, E, D, P') : q.includes('group(Imp, Scan, Fresh')) throw new Error('Источник недоступен'); return { records: [] }; };
    await assert.rejects(VR.metrics(), /Источник недоступен/);
  }
});

test('единая сводка сохраняет закрытые и неизвестные статусы, SLA и сигналы считаются только по открытым', async () => {
  const { VR } = loadVR({ ext: () => ({}) });
  const row = { St: 'new', Sev: 'high', Age: '8-30', Over: '1', Soon: '1', T: 'True', E: 'False', D: 'False', P: 'True', N: '3' };
  VR.pdql = async q => ({ records: q.includes('group(St, T, E') ? [row, { ...row, E: 'True', N: '5' }, { ...row, St: 'fixed', N: '2' }, { ...row, St: 'unknown', N: '1' }] : q.includes('as Over)') ? [{ Sev: 'high', Age: '8-30', Over: '1', Soon: '1', N: '8' }] : [] });
  const result = await VR.metrics(), c = VR.computeMetrics(result);
  assert.equal(c.total, 11); assert.equal(c.fixed, 2); assert.equal(c.overdue, 8);
  assert.equal(c.trend, 8); assert.equal(c.expl, 5); assert.equal(c.new30, 8);
  assert.equal(result.slaRows.length, 1); assert.equal(result.signals.length, 2);
});

test('пустой статус сверяется с исходным запросом, сигналы сохраняют регистр значений API', async () => {
  const { VR } = loadVR({ ext: () => ({}) });
  VR.pdql = async q => {
    if (q.includes('group(St, T, E')) return { records: [{ St: '', N: '9000' }, { St: 'InProgress', N: '2', T: 'True' }] };
    if (q.includes('group(St, COUNT')) return { records: [{ St: 'InProgress', N: '2' }] };
    return { records: [] };
  };
  const c = VR.computeMetrics(await VR.metrics()); assert.equal(c.total, 2); assert.equal(c.trend, 2);
});

test('обзор откатывается к отдельным расчётам при неподдерживаемом PDQL или достижении лимита групп', async () => {
  for (const mode of ['HTTP 400', 'limit', 'legacy']) {
    const { VR, calls } = loadVR({ ext: () => ({}) });
    VR.isLegacyUi = () => mode === 'legacy';
    VR.pdql = async (q, limit) => {
      calls.pdql.push(q);
      if (q.includes('group(St, T, E')) {
        if (mode === 'HTTP 400') throw new Error(mode);
        return { records: Array(limit).fill({ St: 'new', N: 99 }) };
      }
      return { records: q.includes('group(St, COUNT') ? [{ St: 'fixed', N: 5 }] : [] };
    };
    const c = VR.computeMetrics(await VR.metrics()); assert.equal(c.total, 5); assert.equal(c.fixed, 5);
    assert.equal(calls.pdql.some(q => q.includes('group(St, T, E')), mode !== 'legacy');
  }
});

test('обзор публикует покрытие, узлы и тренды до готовности SLA, истории и внешних сигналов', async () => {
  const { VR } = loadVR();
  const sla = Promise.withResolvers(), enrichment = Promise.withResolvers(), history = Promise.withResolvers();
  const shown = Promise.withResolvers(), historyStarted = Promise.withResolvers();
  const updates = new Map(), queries = [];
  VR.pdql = async q => {
    queries.push(q);
    if (q.startsWith('timepoint(')) { historyStarted.resolve(); return history.promise; }
    if (q.includes('as Over)')) return sla.promise;
    if (q.includes('as CVE,')) return { records: [{ CVE: 'CVE-2025-1111', Hosts: 2, Score: 9, N: 3 }] };
    return { records: [] };
  };
  VR.ext = async op => op === 'enrich' ? enrichment.promise : {};
  const result = VR.metrics({ deep: true, onProgress: (section, value) => {
    updates.set(section, value);
    if (updates.has('assets') && updates.has('topHosts') && updates.has('trendTop')) shown.resolve();
  } });
  await shown.promise;
  assert.match(queries[0], /group\(Imp, Scan, Fresh/);
  assert.match(queries[1], /sort\(CV desc\)/);
  assert.equal(updates.has('slaRows'), false);
  assert.equal(updates.has('trendSignals'), false);
  assert.equal(queries.some(q => q.startsWith('timepoint(')), false);
  assert.equal(updates.get('trendTop')[0].CVE, 'CVE-2025-1111');

  sla.resolve({ records: [] });
  await historyStarted.promise;
  assert.equal(updates.has('trendSignals'), false);
  history.resolve({ records: [{ Sev: 'high', N: 2 }] });
  enrichment.resolve({ results: { 'CVE-2025-1111': { kev: true, epss: { epss: 0.39 } } } });
  const completed = await result;
  assert.equal(updates.get('trendTop')[0].epss, undefined);
  assert.equal(completed.trendTop[0].epss, 0.39);
  assert.equal(completed.trendTop[0].kev, true);
  assert.equal(completed.trendTop[0]._h, undefined);
  assert.equal(completed.past30[0].N, 2);
});

test('ошибка SLA оставляет опубликованные данные покрытия и статусов', async () => {
  const { VR } = loadVR({ ext: () => ({}) });
  const sla = Promise.withResolvers(), otherData = Promise.withResolvers();
  const updates = new Map(), queries = [];
  VR.pdql = async q => {
    queries.push(q);
    if (q.includes('as Over)')) return sla.promise;
    return { records: q.includes('group(St, T, E, D, P') ? [{ St: 'new', N: '8' }] : [] };
  };
  const result = VR.metrics({ deep: true, onProgress: (section, value) => {
    updates.set(section, value);
    if (updates.has('assets') && updates.has('statuses')) otherData.resolve();
  } });
  await otherData.promise;
  assert.equal(updates.get('statuses')[0].N, '8');
  assert.ok(Array.isArray(updates.get('assets')));
  assert.equal(updates.has('slaRows'), false);
  sla.reject(new Error('Таймаут SLA'));
  await assert.rejects(result, /Таймаут SLA/);
  assert.equal(updates.get('slaRows').error, 'Таймаут SLA');
  assert.match(updates.get('past30').error, /пропущен/);
  assert.equal(queries.some(q => q.startsWith('timepoint(')), false);
});

test('быстрое обновление запрашивает только покрытие активов и топ-10 узлов', async () => {
  const { VR, calls } = loadVR({ ext: () => ({}) });
  const published = [];
  const result = await VR.metrics({ quick: true, deep: true, onProgress: part => published.push(part) });
  assert.equal(calls.pdql.length, 2);
  assert.match(calls.pdql[0].pdql, /group\(Imp, Scan, Fresh/);
  assert.match(calls.pdql[1].pdql, /sort\(CV desc\) \| limit\(10\)$/);
  assert.equal(calls.pdql[1].limit, 10);
  assert.equal(result.quick, true);
  assert.equal('slaRows' in result, false);
  assert.equal('statuses' in result, false);
  assert.equal('past30' in result, false);
  assert.deepEqual(published, ['base', 'assets', 'topHosts']);
});

test('полный пересчёт получает первые 15 трендов после сортировки на стороне MP VM', async () => {
  const { VR, calls } = loadVR({ ext: () => ({}) });
  await VR.metrics();
  const trends = calls.pdql.filter(c => c.pdql.includes('group(CVE, MAX(Score)'));
  assert.equal(trends.length, 1);
  assert.equal(trends[0].limit, 15);
  assert.match(trends[0].pdql, /sort\(Hosts desc, Score desc, CVE asc\) \| limit\(15\)$/);
});
