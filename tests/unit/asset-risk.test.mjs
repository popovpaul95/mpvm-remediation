import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadVR } from './_load.mjs';

const id = '1e5569fb-4940-0001-0000-0000000000e9';
const otherId = '1e5569fb-4940-0001-0000-0000000000e0';
const sample = VR => ({
  assets: [{ id, expl: 1, trend: 0, crit: 0, rce: 0, imp: 'M', os: 'Linux', type: 'Server', cE: 291, cV: 0, cF: 0, ctx: 1, risk: 299, zone: 'low' }],
  weights: VR.riskDefaults(),
});

test('Риск: KEV сверяет все CVE нужных строк, повторный расчёт обновляет сводки и причины', async () => {
  const { VR } = loadVR();
  const result = sample(VR);
  const cves = Array.from({ length: 230 }, (_, i) => `CVE-2026-${1000 + i}`);
  VR.pdql = async pdql => {
    assert.match(pdql, /Host\.@Vulners\.Metrics\.Exploitable as E/);
    assert.match(pdql, /filter\(St in \[[^\]]+\] and E = true and CVE like/);
    assert.match(pdql, /group\(HostId, CVE,/);
    return { records: [
      ...cves.map(CVE => ({ HostId: id.toUpperCase(), CVE })),
      { HostId: id, CVE: cves.at(-1).toLowerCase() },
      { HostId: otherId, CVE: 'CVE-2026-8888' },
    ] };
  };
  let matches = [cves.at(-1)];
  VR.ext = async (op, args) => {
    assert.equal(op, 'kev-lookup');
    assert.deepEqual([...args.cves], cves);
    return { matches, checked: args.cves.length, error: null };
  };
  await VR.assetRiskKev(result);
  await VR.assetRiskKev(result);
  const asset = result.assets[0];
  assert.equal(asset.kev, 1);
  assert.equal(asset.why, '1 KEV, 1 с эксплойтом');
  assert.equal(result.kevChecked, 230);
  assert.equal(asset.zone, 'medium');
  assert.equal(result.byZone[0].key, 'medium');
  for (const group of [result.byZone, result.byImp, result.byOs, result.byType]) assert.equal(group[0].avg, asset.risk);
  matches = [];
  await VR.assetRiskKev(result);
  assert.equal(asset.kev, 0);
  assert.equal(asset.why, '1 с эксплойтом');
  assert.equal(result.byZone[0].key, 'low');
});

test('Риск: ошибка недоступного каталога сохраняет предыдущее значение', async () => {
  const { VR } = loadVR();
  const result = sample(VR);
  result.assets[0].kev = 1;
  VR.pdql = async () => ({ records: [{ HostId: id, CVE: 'CVE-2026-1000' }] });
  VR.ext = async () => ({ matches: [], checked: 0, error: 'Сбой CISA' });
  await assert.rejects(() => VR.assetRiskKev(result), /Сбой CISA/);
  assert.equal(result.assets[0].kev, 1);
  assert.equal(result.assets[0].risk, 299);
});
