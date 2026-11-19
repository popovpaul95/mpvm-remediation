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
