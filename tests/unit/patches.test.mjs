import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadVR, deq } from './_load.mjs';
const host = (name, id) => ({ '@Host': { name, id } });
const row = (patch, h, n, extra = {}) => ({ ...host(h, 'id-' + h), OS: 'Windows 2022', Imp: { value: 'H' }, Patch: patch, PDate: '2026-09-08T00:00:00Z', N: String(n), MaxScore: '9,1', Trend: '1', Expl: '2', Crit: '0', ...extra });

test('патчи: агрегация патч x актив, ссылки, строка без ссылки, сортировка по числу уязвимостей', async () => {
  const { VR } = loadVR();
  VR.pdql = async q => /Link/.test(q) && !/@Host/.test(q)
    ? { records: [{ Patch: 'KB5122882', Link: { url: 'https://catalog/KB5122882' }, N: '3' }, { Patch: null, Link: { url: null }, N: '5' }] }
    : { records: [row('KB5122882', 'h1', 2), row('KB5122882', 'h2', 1), row('KB5122876', 'h1', 10, { Trend: '0', Expl: '0', MaxScore: '7' }), row('', 'h3', 5), row('KB5122882', 'h1', 4, { Imp: { value: 'L' }, MaxScore: '9,8' })] };
  const r = await VR.patches({});
  deq(r.patches.map(p => [p.patch, p.n, p.hostsCount, p.url, p.kb]), [['KB5122876', 10, 1, '', 'KB5122876'], ['KB5122882', 7, 2, 'https://catalog/KB5122882', 'KB5122882']]);
  assert.equal(r.patches[1].hosts.find(h => h.id === 'id-h1').n, 6, 'узел учитывается один раз, уязвимости суммируются');
  assert.equal(r.patches[1].hosts.find(h => h.id === 'id-h1').maxScore, 9.8);
  assert.equal(r.patches[1].trend, 3); assert.equal(r.patches[1].maxScore, 9.8); assert.equal(r.patches[1].date, '2026-09-08T00:00:00Z');
  assert.equal(r.noLink.n, 5); assert.equal(r.noLink.hostsCount, 1);
  deq(r.total, { patches: 2, patchesWithLink: 1, vulns: 17, hosts: 2, noLinkVulns: 5, noLinkHosts: 1 });
});
test('детали патча: экземпляры по Id, CVE, узлы; задача Jira на патч', async () => {
  process.env.TZ = 'Europe/Moscow';
  const { VR } = loadVR({ now: '2026-09-29T21:30:00Z' });
  const ID = 'a'.repeat(32) + '_' + 'b'.repeat(32) + '_' + '1e1e0794348140010000000000052b21';
  const rec = (h, id, cve, score, extra = {}) => ({ ...host(h, 'id-' + h), OS: 'Windows 2022', Imp: { value: 'H' }, Patch: 'KB1', Name: { name: 'Уязвимость X' }, CVE: { displayName: cve }, Score: String(score), Id: id, St: { value: 'new' }, T: 'False', E: 'True', ...extra });
  VR.pdql = async () => ({ records: [rec('h1', ID, 'CVE-1', 9.3), rec('h1', ID, 'CVE-1', 9.3), rec('h1', ID, 'CVE-2', 9.3, { T: 'True' }), rec('h2', ID.replace(/a/g, 'c'), 'CVE-1', 7)] });
  const d = await VR.patchDetail({ patch: 'KB1' });
  assert.equal(d.rows, 2, 'экземпляр с двумя CVE считается один раз'); assert.equal(d.ids.length, 2); assert.equal(d.hosts.length, 2); assert.equal(d.hosts[0].n, 1);
  deq(d.cves.map(c => [c.cve, c.n, c.score, c.trend]), [['CVE-1', 2, 9.3, false], ['CVE-2', 1, 9.3, true]]);
  assert.equal(d.vulns[0].n, 2);
  const issue = VR.buildPatchJiraIssue({ patch: { patch: 'Накопительное обновление KB5122876', url: 'https://catalog/KB5122876', date: '2026-09-08T00:00:00Z', maxScore: 9.3, kb: 'KB5122876' }, detail: d, enrich: { results: { 'CVE-1': { kev: { dateAdded: '2026-01-01' } } } }, sla: { slaCritDays: 1, slaHighDays: 7 }, host: 'mp.test' });
  assert.equal(issue.summary, 'Установить Накопительное обновление KB5122876 на 2 узлах: закрывает 2 уязвимостей (2 CVE) [KEV]');
  assert.equal(issue.level, 'P0'); assert.equal(issue.dueDate, '2026-10-01'); deq(issue.ids, d.ids); deq(issue.labels, ['mpvm-remediation', 'mpvm-patch', 'mpvm-kb5122876']);
  for (const s of ['https://catalog/KB5122876', '1 CVE в каталоге CISA KEV', '|CVE-1|9.3|-|да|-|да|2|', '* h1 (Windows 2022, значимость высокая, 1 уязв., max CVSS 9.3)']) assert.ok(issue.description.includes(s), s);
  assert.ok(issue.csv.includes('id-h1')); assert.ok(issue.csv.includes('Windows 2022')); assert.ok(issue.csv.includes('CVE-2'));
  const plain = VR.buildPatchJiraIssue({ patch: { patch: 'KB1', url: '', date: '', maxScore: 6, kb: 'KB1' }, detail: { ...d, cves: d.cves.map(c => ({ ...c, trend: false })) }, enrich: null, sla: {} });
  assert.equal(plain.level, 'P3'); assert.ok(!/\[/.test(plain.summary));
});

test('PDQL патчей повторяет HasPatch после select (D14), сбой ссылок и усечение видны', async () => {
  const { VR, calls } = loadVR();
  VR.pdql = async (q, limit) => { calls.pdql.push({ q, limit }); return /Link/.test(q) && !/@Host/.test(q) ? { records: [] } : { records: Array.from({ length: limit }, (_, i) => row('KB5122882', 'h' + i, 1)) }; };
  const r = await VR.patches({ limit: 3 });
  for (const c of calls.pdql) { const post = c.q.split('| select(')[1]; assert.match(post, /filter\(St in \[[^\]]*\] and P = true/, c.q.slice(0, 80)); }
  assert.equal(r.truncated, true); assert.equal(r.linksFailed, true); assert.equal(r.total.patchesWithLink, 0); assert.equal(r.total.patches, 1);
  const d = VR.patchesPdql().detail('KB1'); assert.match(d.split('| select(')[1], /P = true and Patch = "KB1"/);
});
test('задача на патч при усеченной выборке: «не менее» в заголовке (D24)', () => {
  const { VR } = loadVR();
  const d = { rows: 20000, truncated: true, ids: ['a'], hosts: [{ host: 'h', os: '', imp: 'H', n: 1, maxScore: 5 }], cves: [{ cve: 'CVE-1', score: 5, n: 1 }], vulns: [] };
  const issue = VR.buildPatchJiraIssue({ patch: { patch: 'KB5122882', url: '', date: '', maxScore: 5, kb: 'KB5122882' }, detail: d, enrich: null, sla: {} });
  assert.ok(issue.summary.includes('закрывает не менее 20000 уязвимостей'), issue.summary);
});

test('первая страница патчей приходит одним запросом по группам, включая ссылки', async () => {
  const { VR, calls } = loadVR();
  VR.pdql = async (q, limit, offset) => {
    calls.pdql.push({ q, limit, offset });
    return { records: [
      { Patch: 'KB1234567', Hosts: 17, N: 65, MaxScore: 9, Urls: { data: ['', 'https://vendor.example/KB1234567'], totalCount: 2 } },
      { Patch: '', Hosts: 5, N: 6, Urls: [] },
    ] };
  };
  const result = await VR.patches({ preview: true });
  assert.equal(calls.pdql.length, 1);
  assert.equal(calls.pdql[0].limit, 50);
  assert.equal(calls.pdql[0].offset, 0);
  assert.match(calls.pdql[0].q, /group\(Patch, COUNTUNIQUE\(HostId\) as Hosts, compactunique\(Url\) as Urls,/);
  assert.match(calls.pdql[0].q, /sort\(N desc, Patch asc\) \| limit\(50\)$/);
  assert.equal(result.patches[0].url, 'https://vendor.example/KB1234567');
  assert.equal(result.patches[0].hostsCount, 17);
  assert.equal(result.total.hosts, null);
  assert.equal(result.total.noLinkHosts, 5);
});

test('очередь транслирует лимит и порядок в PDQL, а предпросмотр деталей сохраняет CVSS', async () => {
  const { VR, calls } = loadVR();
  VR.systemInfo = async () => ({ productVersion: '28.1.49339' });
  await VR.product();
  const queue = await VR.queue();
  assert.equal(queue.hostIds, undefined);
  assert.equal(calls.pdql.length, 1);
  assert.equal(calls.pdql[0].offset, 0);
  assert.doesNotMatch(calls.pdql[0].pdql, /Host\.@Id in \[/);
  await VR.queueDetail({ scope: 'softs', soft: 'Example', ver: '1', minScore: 7, limit: 50 });
  await VR.queueDetail({ scope: 'softs', soft: 'Example', ver: '1', minScore: 7, limit: 20000 });
  await VR.patchDetail({ patch: 'KB1234567', limit: 50 });
  assert.deepEqual(calls.pdql.map(c => c.limit), [50, 50, 20000, 50]);
  assert.equal((queue.pdql.match(/\| calc\(/g) || []).length, 2);
  assert.match(queue.pdql, /calc\(N \+ High \* 2 \+ Crit \* 4 \+ Expl \* 3 \+ Trend \* 8 as Risk\) \| sort\(Risk desc, Soft asc, Ver asc\) \| limit\(50\)$/);
  assert.match(calls.pdql[1].pdql, /and Score >= 7\) \| sort\(Score desc, Id asc, CVE asc\) \| limit\(50\)$/);
  assert.match(calls.pdql[2].pdql, /and Score >= 7\)$/);
  assert.match(calls.pdql[3].pdql, /sort\(Score desc, Id asc, CVE asc\) \| limit\(50\)$/);
});

test('глобальная очередь использует последовательные вычисления до подтверждения версии 28.1+', async () => {
  const { VR } = loadVR();
  for (const version of [null, '27.6.33103', '28.0.42578']) {
    if (version) {
      VR.resetProduct();
      VR.systemInfo = async () => ({ productVersion: version });
      await VR.product();
    }
    const { pdql } = await VR.queue();
    assert.match(pdql, /^select\(/);
    assert.match(pdql, /calc\(if T = true then 1 else 0 as fT\) \| calc\(if E = true then 1 else 0 as fE\)/);
    assert.match(pdql, /sort\(Risk desc, Soft asc, Ver asc\) \| limit\(50\)$/);
  }
});

test('Быстрый режим фиксирует ID активов в очереди, деталях и расширенных патчах', async () => {
  const { VR, calls } = loadVR();
  const hostId = '2e5569fb-4940-0001-0000-0000000000e9';
  const pdql = VR.pdql;
  VR.pdql = async (q, ...args) => {
    if (q.includes('sort(CV desc, HostId asc)')) return { records: [{ HostId: hostId }, { HostId: 'invalid' }] };
    return pdql(q, ...args);
  };
  const queue = await VR.queue({ scope: 'packages', priority: true, minScore: 7 });
  deq(queue.hostIds, [hostId]);
  await VR.queueDetail({ scope: queue.scope, soft: 'product', ver: '1', hostIds: queue.hostIds, minScore: 7 });
  const result = await VR.patches({ preview: true, priority: true });
  deq(result.hostIds, [hostId]);
  await VR.patches({ hostIds: result.hostIds });
  await VR.patchDetail({ patch: 'KB1234567', hostIds: result.hostIds });
  for (const [i, { pdql: query }] of calls.pdql.entries()) {
    assert.ok(query.startsWith(`filter(${i < 2 ? 'UnixHost' : 'Host'}.@Id in [${hostId}] and `), query);
    assert.match(query, /^filter\(.*?\) \| select\(/);
  }
  assert.equal(calls.pdql.length, 6);
  const empty = await VR.patches({ preview: true, hostIds: [] });
  deq(empty.patches, []);
  assert.equal(calls.pdql.length, 6, 'нет подходящих активов: общая агрегация не запускается');
});
