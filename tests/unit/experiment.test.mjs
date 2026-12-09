import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { loadVR, ROOT } from './_load.mjs';

const experiment = () => {
  const context = loadVR();
  vm.runInContext(fs.readFileSync(`${ROOT}/content/experiment.js`, 'utf8'), context.ctx);
  return context;
};
const plain = value => JSON.parse(JSON.stringify(value));

test('аудит паролей не запрашивает Password у типов, содержащих только Login', async () => {
  const { VR, calls } = experiment();
  const data = await VR.auditCredentials();
  assert.equal(data.failed.length, 0);
  assert.equal(calls.pdql.length, 21);
  for (const { pdql } of calls.pdql) assert.doesNotMatch(pdql, /RadminLoginBruteforceArgument|RdpLocked(?:Admin)?AccountBruteforceArgument/);
  assert.ok(calls.pdql.some(({ pdql }) => pdql.includes('RadminAccountBruteforceArgument>.Password')));
});

test('выбор целей сохраняет исходный limit и не расширяет предел запроса', async () => {
  const { VR } = experiment();
  const cases = [
    ['filter(WindowsHost) | select(@Host) | limit( 2 )', 5, 2, 'filter(WindowsHost)'],
    ['filter(WindowsHost) | limit(2) | select(@Host)', 5, 2, 'filter(WindowsHost)'],
    ['filter(WindowsHost) | limit(200)', 3, 3, 'filter(WindowsHost)'],
    ['select(@Host) | limit(1)', 5, 1, 'select('],
    ['filter(Host.Fqdn = "host | limit(400)")', 2, 2, 'filter(Host.Fqdn = "host | limit(400)")'],
  ];
  VR.pdql = async (_, limit) => ({ records: Array.from({ length: limit + 1 }, (_, i) => ({ Fqdn: `node${i}.test` })) });
  for (const [pdql, limit, expected, prefix] of cases) {
    const result = await VR.pdqlTargets({ pdql, limit });
    assert.ok(result.pdql.startsWith(prefix), result.pdql);
    assert.match(result.pdql, new RegExp(`\\| limit\\(${expected}\\)$`));
    assert.equal((result.pdql.match(/\bselect\(/g) || []).length, 1, result.pdql);
    assert.equal(result.targets.length, expected);
  }
  await assert.rejects(() => VR.pdqlTargets({ pdql: 'filter(WindowsHost) | limit(0)' }), /положительным целым/);
});

test('замена целей сохраняет исключения, расписание и ограничения задачи, у копии расписание отключено', () => {
  const { VR } = experiment();
  const src = {
    name: 'Проверка', agent: { id: 'collector' }, profile: { id: 'profile' }, scope: { id: 'scope' },
    include: { assets: [{ id: 'old-asset' }], targets: ['old.test'], assetsGroups: [{ id: 'old-group' }] },
    exclude: { assets: [{ id: 'asset', name: 'Excluded asset' }], targets: ['excluded.test'], assetsGroups: [{ id: 'group', name: 'Excluded group' }] },
    triggerParameters: { type: 'Weekly', isEnabled: true, atTime: '21:00:00', daysOfWeek: ['sunday'] },
    deniedScanSettings: { isEnabled: true, periods: [{ daysOfWeek: ['monday'] }] },
    overrides: { 'setting': 'value' },
  };
  const body = plain(VR.taskBodyWithTargets(src, ['new.test'], { preserveSchedule: true, preferFqdn: false }));
  assert.deepEqual(body.include, { assets: [], targets: ['new.test'], assetsGroups: [] });
  assert.deepEqual(body.exclude, { assets: [{ id: 'asset' }], targets: ['excluded.test'], assetsGroups: [{ id: 'group' }] });
  assert.deepEqual(body.triggerParameters, src.triggerParameters);
  assert.deepEqual(body.deniedScanSettings, src.deniedScanSettings);
  assert.deepEqual(body.overrides, src.overrides);
  assert.equal(body.isFqdnPriority, false);
  assert.equal(src.include.targets[0], 'old.test');

  const copy = plain(VR.taskBodyWithTargets(src, ['copy.test'], { name: 'Копия' }));
  assert.deepEqual(copy.exclude, body.exclude);
  assert.equal(copy.triggerParameters.isEnabled, false);
  assert.throws(() => VR.taskBodyWithTargets({ ...src, exclude: { assets: [{}] } }, ['new.test']), /отсутствует идентификатор/);
});

test('список исключений находит дубликаты активов и групп без повторной записи очищенного правила', async () => {
  const { VR } = experiment();
  VR.get = async () => [{ id: 'rule', targets: {
    assets: [{ id: 'asset' }, { id: 'asset' }], assetGroups: [{ id: 'group' }, { id: 'group' }], networkAddresses: ['excluded.test'],
  } }];
  const [entry] = await VR.exclusionList();
  assert.deepEqual(plain(entry.counts), { groups: 2, assets: 2, networks: 1, dupGroups: 1, dupAssets: 1, dupNetworks: 0 });
  const saved = [];
  VR.saveExclusion = async (id, value) => saved.push({ id, value });
  assert.deepEqual(plain((await VR.dedupExclusion(entry)).removed), { networks: 0, assets: 1, groups: 1 });
  assert.equal(saved[0].id, 'rule');
  assert.deepEqual(plain((await VR.dedupExclusion(saved[0].value)).removed), { networks: 0, assets: 0, groups: 0 });
  assert.equal(saved.length, 1);
});

test('модель: общие типы загружаются один раз, порядок путей сохраняется при разных задержках', async () => {
  const { VR } = experiment();
  const child = type => ({ name: type, kind: 'entity', type });
  const model = { R: ['A', 'B', 'C', 'D', 'E'], A: ['X'], B: ['X'], X: ['R'] };
  const calls = []; let active = 0, max = 0;
  VR.modelType = async type => {
    calls.push(type); max = Math.max(max, ++active);
    await new Promise(r => setTimeout(r, type === 'A' ? 5 : 0));
    active--; if (type === 'E') throw new Error('недоступен');
    return { properties: (model[type] || []).map(child) };
  };
  const rows = await VR.modelTree({ root: 'R', depth: 3 });
  assert.deepEqual(Array.from(rows, r => r.path), ['R.A', 'R.A.X', 'R.A.X.R', 'R.B', 'R.B.X', 'R.B.X.R', 'R.C', 'R.D', 'R.E']);
  assert.equal(calls.length, new Set(calls).size);
  assert.ok(max > 1 && max <= 4);
});

test('предпросмотр аудита получает не более 50 учётных записей по типам', async () => {
  const { VR } = experiment();
  const calls = [];
  VR.pdql = async (q, limit) => {
    calls.push(limit);
    assert.match(q, new RegExp(`limit\\(${limit}\\)$`));
    const n = calls.length === 1 ? 20 : limit;
    return { records: Array.from({ length: n }, (_, i) => ({ Login: `test${i}`, Pwd: '', HostId: 'fixture' })) };
  };
  const report = await VR.auditCredentials({ previewLimit: 50 });
  assert.deepEqual(calls, [50, 30]);
  assert.equal(report.items.length, 50);
  assert.equal(report.incomplete, true);
});

test('список динамических групп загружается без запроса каждой группы', async () => {
  const { VR } = experiment();
  const calls = [];
  VR.get = async path => { calls.push(path); return [{ id: 'g1', name: 'Group', groupType: 'dynamic', children: [] }]; };
  const list = await VR.dynGroups();
  assert.equal(calls.length, 1);
  assert.match(calls[0], /hierarchy$/);
  assert.equal(list[0].predicate, null);
});

test('модель: сбой чтения корня отображается как ошибка', async () => {
  const { VR } = experiment();
  VR.modelType = async () => { throw new Error('недоступен'); };
  await assert.rejects(() => VR.modelTree(), /недоступен/);
});
