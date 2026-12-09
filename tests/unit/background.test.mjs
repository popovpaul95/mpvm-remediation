import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../../background.js', import.meta.url), 'utf8');

function worker(initial = {}) {
  const memory = { ...initial };
  const reads = [];
  let listen;
  const ctx = {
    AbortSignal, URL, URLSearchParams, btoa,
    chrome: {
      runtime: { onMessage: { addListener: fn => { listen = fn; } } },
      storage: { local: {
        get: (keys, cb) => { reads.push(...keys); cb(Object.fromEntries(keys.map(key => [key, memory[key]]))); },
        set: (data, cb) => { Object.assign(memory, structuredClone(data)); cb(); },
      } },
    },
  };
  vm.runInNewContext(source, ctx);
  const run = (op, params = {}) => new Promise(resolve => listen({ type: 'ext', op, params }, {}, resolve)).then(structuredClone);
  return { ctx, memory, reads, run };
}

const response = data => ({ ok: true, json: async () => data, text: async () => JSON.stringify(data) });
const error = (status, data = {}) => ({ ...response(data), ok: false, status });

test('NVD получает до 100 CVE за один запрос параллельно с EPSS и использует кэш', async () => {
  const { ctx, run } = worker({ vr_settings: { kevEnabled: false } });
  const cves = Array.from({ length: 101 }, (_, i) => `CVE-2025-${10000 + i}`);
  const nvdRequests = [];
  const finishEpss = [];
  ctx.fetch = async url => {
    const request = new URL(url);
    if (request.hostname === 'api.first.org') return new Promise(resolve => finishEpss.push(resolve));
    const batch = request.searchParams.get('cveIds').split(',');
    nvdRequests.push(batch);
    return response({ vulnerabilities: batch.filter(cve => cve !== cves[0]).reverse().map(id => ({ cve: { id } })) });
  };
  const busy = run('enrich', { cves });
  await setImmediate();
  assert.deepEqual(nvdRequests.map(batch => batch.length), [100, 1]);
  assert.equal(finishEpss.length, 1);
  finishEpss.shift()(response({ data: [] }));
  await setImmediate();
  finishEpss.shift()(response({ data: [] }));
  const { ok, result } = await busy;
  assert.equal(ok, true);
  assert.equal(result.results[cves[0]].nvd.missing, true);
  assert.equal(result.results[cves.at(-1)].nvd.missing, undefined);
  assert.equal(result.meta.nvdSkipped, 0);
  ctx.fetch = () => { throw new Error('повторный сетевой вызов'); };
  const cached = await run('enrich', { cves });
  assert.deepEqual(cached.result.results, result.results);
});

test('CISA обслуживает параллельные обновления одним запросом, а сбой со старым каталогом виден', async () => {
  const { ctx, run } = worker();
  const cves = Array.from({ length: 240 }, (_, i) => `CVE-2025-${10000 + i}`);
  let requests = 0, release;
  ctx.fetch = () => { requests++; return new Promise(resolve => { release = resolve; }); };
  const refresh = run('kev-refresh');
  const lookup = run('kev-lookup', { cves });
  await setImmediate();
  assert.equal(requests, 1);
  release(response({ count: 1, dateReleased: '2026-12-01', vulnerabilities: [{ cveID: cves.at(-1) }] }));
  assert.equal((await refresh).result.count, 1);
  assert.deepEqual((await lookup).result, { matches: [cves.at(-1)], checked: 240, error: null, dateReleased: '2026-12-01' });
  ctx.fetch = async () => error(503);
  const failed = (await run('kev-refresh')).result;
  assert.equal(failed.count, 1);
  assert.match(failed.error, /503/);
});

test('Параллельные сохранения настроек с разных экранов сохраняют обе правки', async () => {
  const { run } = worker();
  await Promise.all([
    run('settings-set', { settings: { slaHighDays: 12 } }),
    run('settings-set', { settings: { jiraProject: 'TEST' } }),
  ]);
  const { result } = await run('settings-get');
  assert.equal(result.slaHighDays, 12);
  assert.equal(result.jiraProject, 'TEST');
  assert.equal((await run('toString')).ok, false);
});

test('БДУ: старый импорт читается, сведения о новом импорте не требуют чтения всего справочника', async () => {
  const { run, reads } = worker({ vr_bdu: { _meta: { ts: 1, rows: 10, source: 'old' } } });
  assert.equal((await run('bdu-info')).result.rows, 10);
  assert.equal((await run('bdu-import', { map: { 'CVE-2025-1111': [{ id: 'TEST' }] }, source: 'new' })).result.rows, 1);
  reads.length = 0;
  assert.equal((await run('bdu-info')).result.source, 'new');
  assert.deepEqual(reads, ['vr_bdu_meta']);
});

test('Jira: поиск в Data Center и Cloud, переход на новый API на URL с собственным доменом', async () => {
  for (const [jiraUrl, expected] of [
    ['https://team.atlassian.net', ['/rest/api/2/search/jql', '/rest/api/2/search/jql']],
    ['https://jira.example/dc', ['/dc/rest/api/2/search', '/dc/rest/api/2/search']],
    ['https://jira.example/cloud', ['/cloud/rest/api/2/search', '/cloud/rest/api/2/search/jql', '/cloud/rest/api/2/search/jql']],
  ]) {
    const { ctx, run } = worker({ vr_settings: { jiraUrl, jiraAuth: 'bearer', jiraToken: 'test' } });
    const paths = [];
    ctx.fetch = async url => {
      const { pathname, searchParams } = new URL(url);
      paths.push(pathname);
      assert.equal(searchParams.get('jql'), 'labels = "test" ORDER BY created DESC');
      if (pathname === '/cloud/rest/api/2/search') return error(410);
      return response({ issues: [{ key: 'TEST-1', fields: { summary: 'Задача' } }] });
    };
    for (let i = 0; i < 2; i++) assert.equal((await run('jira-search', { label: 'test' })).result[0].url, `${jiraUrl}/browse/TEST-1`);
    assert.deepEqual(paths, expected);
  }
});

test('Jira: повтор после отклонения необязательного поля использует исходное подключение', async () => {
  const { ctx, run, memory } = worker({ vr_settings: { jiraUrl: 'https://old.example', jiraAuth: 'bearer', jiraToken: 'old' } });
  const requests = [];
  ctx.fetch = async (url, opts) => {
    requests.push({ url, auth: opts.headers.Authorization, fields: JSON.parse(opts.body).fields });
    memory.vr_settings = { jiraUrl: 'https://new.example', jiraAuth: 'bearer', jiraToken: 'new' };
    return requests.length === 1 ? error(400, { errors: { priority: 'unsupported' } }) : response({ key: 'TEST-2' });
  };
  const { result } = await run('jira-create', { project: 'TEST', priority: 'P1' });
  assert.equal(result.url, 'https://old.example/browse/TEST-2');
  assert.deepEqual(requests.map(r => [r.url, r.auth, r.fields.priority?.name]), [
    ['https://old.example/rest/api/2/issue', 'Bearer old', 'High'],
    ['https://old.example/rest/api/2/issue', 'Bearer old', undefined],
  ]);
});
