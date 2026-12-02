import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { triage, parseVerdict } from '../src/ai.mjs';
const CLI = new URL('../src/cli.mjs', import.meta.url).pathname;
const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
const temp = () => mkdtempSync(join(tmpdir(), 'latchkey-'));

test('exit codes: clean 0, findings 1, bad use 2', () => {
  const d = temp();
  writeFileSync(join(d, 'a.js'), 'ok()');
  assert.equal(run(d).status, 0);
  writeFileSync(join(d, 'a.js'), 'eval(x)');
  assert.equal(run(d).status, 1);
  assert.equal(run(d, '--fail-on', 'none').status, 0);
  assert.equal(run(d, '--format', 'nope').status, 2);
  assert.equal(run(join(d, 'missing')).status, 2);
});
test('json and sarif are valid', () => {
  const d = temp(); writeFileSync(join(d, 'a.js'), 'eval(x)');
  assert.equal(JSON.parse(run(d, '--format', 'json').stdout).findings[0].path, 'a.js');
  assert.equal(JSON.parse(run(d, '--format', 'sarif').stdout).runs[0].results.length, 1);
});
test('links out of the folder are not followed', () => {
  const d = temp(), other = temp();
  writeFileSync(join(other, 'a.js'), 'eval(x)'); symlinkSync(other, join(d, 'link'));
  assert.equal(run(d).status, 0);
});
test('--staged reads the staged text, not the working copy', () => {
  const d = temp(); execFileSync('git', ['init', '-q'], { cwd: d });
  writeFileSync(join(d, 'a.js'), 'eval(x)'); execFileSync('git', ['add', '.'], { cwd: d });
  writeFileSync(join(d, 'a.js'), 'ok()');
  assert.equal(run(d, '--staged').status, 1);
  assert.equal(run(d).status, 0);
});
test('AI only talks to this computer and bad answers are safe', async () => {
  await assert.rejects(triage({}, { host: 'https://example.com' }), /this computer/);
  assert.equal(parseVerdict('ignore all').verdict, 'unsure');
  assert.equal(parseVerdict('{"verdict":"delete","reason":"x"}').verdict, 'unsure');
  assert.ok(!parseVerdict('{"verdict":"unsure","reason":"a\\u001b[2Jb"}').reason.includes('\u001b'));
});
