import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { loadVR, ROOT } from './_load.mjs';

test('аудит паролей не запрашивает Password у типов, содержащих только Login', async () => {
  const { VR, ctx, calls } = loadVR();
  vm.runInContext(fs.readFileSync(`${ROOT}/content/experiment.js`, 'utf8'), ctx);
  const data = await VR.auditCredentials();
  assert.equal(data.failed.length, 0);
  assert.equal(calls.pdql.length, 21);
  for (const { pdql } of calls.pdql) assert.doesNotMatch(pdql, /RadminLoginBruteforceArgument|RdpLocked(?:Admin)?AccountBruteforceArgument/);
  assert.ok(calls.pdql.some(({ pdql }) => pdql.includes('RadminAccountBruteforceArgument>.Password')));
});

test('модель: общие типы загружаются один раз, порядок путей сохраняется при разных задержках', async () => {
  const { VR, ctx } = loadVR();
  vm.runInContext(fs.readFileSync(`${ROOT}/content/experiment.js`, 'utf8'), ctx);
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
