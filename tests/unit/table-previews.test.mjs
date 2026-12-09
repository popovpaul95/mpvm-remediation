import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadVR, deq } from './_load.mjs';

const id = n => `01234567-0000-0000-0000-${String(n).padStart(12, '0')}`;

test('Риск: быстрый расчёт выбирает 10 кандидатов по значимости и считает риск только для их ID', async () => {
  const { VR } = loadVR();
  const calls = [];
  VR.pdql = async (q, limit, offset) => {
    calls.push({ q, limit, offset });
    if (calls.length === 1) return { records: Array.from({ length: 10 }, (_, i) => ({ HostId: id(i), CV: 100 - i })) };
    return { records: [{ '@Host': { id: id(1), name: 'host' }, Imp: 'H', N: 2, Crit: 2, MaxScore: 9.5 }] };
  };
  const r = await VR.assetRisk({ importance: 'H' });
  deq(calls.map(c => [c.limit, c.offset]), [[10, 0], [10, 0]]);
  assert.match(calls[0].q, /^filter\(Host\.@Importance = "H"\).*sort\(CV desc, HostId asc\) \| limit\(10\)$/);
  assert.ok(calls[1].q.startsWith(`filter(Host.@Id in [${id(0)}, ${id(1)}`));
  assert.ok(calls[1].q.includes(id(9)));
  assert.ok(!calls[1].q.includes(id(10)));
  assert.equal(r.candidates, 10);
  assert.equal(r.assets.length, 1);
  assert.equal(r.truncated, true);
});

test('Проекты: лимит применяется после сводки полного набора статусов для каждой метки', async () => {
  const { VR } = loadVR();
  VR.pdql = async (q, limit, offset) => {
    assert.equal(limit, 50); assert.equal(offset, 0);
    assert.match(q, /filter\(Tag like "proj:%"\)/);
    assert.match(q, /group\(Tag, COUNT\(\*\) as N, COUNTUNIQUE\(HostId\) as Hosts[^|]+\| sort\(Tag asc\) \| limit\(50\)$/);
    return { records: [{ Tag: 'proj:example', N: 8, Hosts: 4, Count0: 2, Count1: 1, Count5: 3, Count6: 1 }] };
  };
  const { projects, truncated } = await VR.projects({ prefix: 'proj:' });
  deq(projects, [{ tag: 'proj:example', total: 8, fixed: 3, excluded: 1, open: 4, hosts: 4, byStatus: { new: 2, inProgress: 1, fixed: 3, excluded: 1, другие: 1 }, progress: 50, kind: 'proj' }]);
  assert.equal(truncated, false);
});

test('Исключения, образы, веб и покрытие тегами запрашивают 50 строк по умолчанию', async () => {
  const { VR, calls } = loadVR();
  await VR.exclusions();
  await VR.imageSummary();
  await VR.webVulns();
  await VR.tagCoverage();
  assert.equal(calls.pdql.length, 4);
  for (const { pdql, limit, offset } of calls.pdql) {
    assert.equal(limit, 50); assert.equal(offset, 0);
    assert.match(pdql, /\| limit\(50\)$/);
  }
  assert.match(calls.pdql[0].pdql, /^filter\(Host\.@Vulners.Status = "excluded"\).*filter\(St = "excluded"\).*sort\(Risky desc/);
  await VR.webVulns({ limit: 2000 });
  assert.equal(calls.pdql.at(-1).limit, 2000);
  assert.match(calls.pdql.at(-1).pdql, /limit\(2000\)$/);
});

test('Веб: несколько CVE одного экземпляра не увеличивают число открытых уязвимостей сайта', async () => {
  const { VR } = loadVR();
  const common = { '@WebSite': { name: 'test', id: 'site1' }, Id: 'instance1', Score: 9.5 };
  VR.pdql = async () => ({ records: [{ ...common, CVE: 'CVE-2025-1111' }, { ...common, CVE: 'CVE-2025-2222' }] });
  const result = await VR.webVulns();
  assert.equal(result.items.length, 2);
  assert.equal(result.sites[0].n, 1);
  assert.equal(result.sites[0].crit, 1);
});

test('Инвентаризация: предел из PDQL сохраняется для массового назначения тегов', async () => {
  const { VR } = loadVR();
  const pdql = 'select(@Host) | limit(1)';
  VR.pdql = async (q, limit) => {
    assert.equal(q, pdql);
    assert.equal(limit, 1);
    return { records: [{ '@Host': { id: id(1) } }] };
  };
  VR.put = async () => ({});
  const result = await VR.assignAssetTags({ pdql, addIds: ['tag'] });
  assert.equal(result.count, 1);
  assert.equal(result.truncated, false);
});
