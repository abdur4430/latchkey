import test from 'node:test';
import assert from 'node:assert/strict';
import { RULES, scanText, toSarif, safeLine } from '../src/engine.mjs';

// Pieces are joined at run time so no key-shaped text is stored in the repo.
const j = (...p) => p.join('');
const R = 'aB3dE5fG7hJ9kL2mN4pQ6rS8tV1wX3yZ5cD7';
const W = '.github/workflows/ci.yml';
const CASES = [
  // rule, file, should be found, should not be found
  ['aws-access-key', 'a.js', j('AK', 'IA', 'QWERTYUIOPASDFGH'), 'AKIA_SHORT'],
  ['github-token', 'a.js', j('gh', 'p_', R), 'ghp_short'],
  ['stripe-live-key', 'a.js', j('sk_', 'live_', R), j('sk_', 'test_', R)],
  ['anthropic-key', 'a.js', j('sk-', 'ant-', R), 'sk-ant-short'],
  ['openai-key', 'a.js', j('sk-', 'proj-', R), 'sk-proj-short'],
  ['google-api-key', 'a.js', j('AI', 'za', R.slice(0, 35)), 'AIzaShort'],
  ['slack-token', 'a.js', j('xo', 'xb-', R), 'xoxb-1'],
  ['private-key', 'a.pem', j('-----BEGIN ', 'RSA PRIVATE KEY-----'), '-----BEGIN PUBLIC KEY-----'],
  ['database-url', 'a.js', j('postgres://u:', 'h7Gk2pQz@db/x'), 'postgres://u:${PASS}@db/x'],
  ['jwt', 'a.js', j('eyJ', 'hbGciOiJIUzI1', '.eyJ', 'zdWIiOiIxMjM0', '.', R), 'eyJhbGci.no'],
  ['generic-secret', 'a.js', j('const db_pass', 'word = "h7Gk2pQz9w"'), 'const password = "your_password_here"'],
  ['env-secret', '.env', j('SESSION_SE', 'CRET=h7Gk2pQz9w'), 'SESSION_SECRET=${FROM_VAULT}'],
  ['js-eval', 'a.js', 'eval(input)', 'model.eval()'],
  ['js-inner-html', 'a.js', 'el.innerHTML = name;', "el.innerHTML = '';"],
  ['js-command', 'a.js', 'exec(`ls ${dir}`)', "execFile('ls', [dir])"],
  ['sql-join', 'a.js', 'db.query(`SELECT * FROM users WHERE id=${id}`)', "db.query('SELECT * FROM users WHERE id=$1', [id])"],
  ['tls-off', 'a.py', 'requests.get(u, verify=False)', 'requests.get(u, verify=True)'],
  ['weak-hash', 'a.py', 'hashlib.md5(x)', 'hashlib.sha256(x)'],
  ['weak-random', 'a.js', 'const token = Math.random()', 'const jitter = Math.random()'],
  ['cors-any', 'a.js', 'app.use(cors())', "app.use(cors({ origin: 'https://a.test' }))"],
  ['jwt-unverified', 'a.js', "verify(t, k, { algorithms: ['none'] })", "verify(t, k, { algorithms: ['RS256'] })"],
  ['py-exec', 'a.py', 'eval(x)', 'ast.literal_eval(x)'],
  ['py-shell', 'a.py', 'run(x, shell=True)', 'run([x])'],
  ['py-pickle', 'a.py', 'pickle.loads(x)', 'json.loads(x)'],
  ['py-debug', 'a.py', 'app.run(debug=True)', 'app.run()'],
  ['docker-latest', 'Dockerfile', 'FROM node:latest', 'FROM node:22.4.1'],
  ['docker-pipe', 'Dockerfile', 'RUN curl https://a.test/x | sh', 'RUN curl -o x https://a.test/x'],
  ['gha-unpinned', W, '- uses: a/b@v1', `- uses: a/b@${'a1'.repeat(20)}`],
  ['gha-injection', W, '- run: echo ${{ github.event.issue.title }}', 'TITLE: ${{ github.event.issue.title }}'],
  ['gha-write-all', W, 'permissions: write-all', 'permissions: read-all'],
];
const ids = (text, path) => scanText(text, path).map((f) => f.rule);

test('every rule has a case', () => {
  assert.deepEqual([...new Set(CASES.map((c) => c[0]))].sort(), RULES.map((r) => r.id).sort());
});
for (const [rule, path, bad, good] of CASES) test(rule, () => {
  assert.ok(ids(bad, path).includes(rule), `missed: ${rule}`);
  assert.ok(!ids(good, path).includes(rule), `false alarm: ${rule}`);
});
test('reports never contain the secret', () => {
  const key = j('gh', 'p_', R), db = j('postgres://u:', 'h7Gk2pQz9wXy@db/x');
  const out = JSON.stringify([scanText(`const token="${key}"; const u="${db}"`), toSarif(scanText(key))]);
  assert.ok(!out.includes(key) && !out.includes('h7Gk2pQz9wXy'));
  assert.ok(!safeLine(`eval("${key}")`).includes(key));
});
test('a value is reported once, under its specific rule', () => {
  assert.deepEqual(ids(`const api_key = "${j('gh', 'p_', R)}"`, 'a.js'), ['github-token']);
});
test('ignore comments and real positions', () => {
  assert.deepEqual(ids('eval(x) // latchkey:ignore', 'a.js'), []);
  assert.deepEqual(ids('// latchkey:ignore-next\neval(x)', 'a.js'), []);
  const [f] = scanText('\n  eval(x)', 'a.js');
  assert.deepEqual([f.line, f.column], [2, 3]);
});
test('code rules skip comments, secret rules do not', () => {
  assert.deepEqual(ids('// eval(x)', 'a.js'), []);
  assert.deepEqual(ids(`// ${j('gh', 'p_', R)}`, 'a.js'), ['github-token']);
});
test('very long lines finish quickly', () => {
  const t = Date.now();
  for (const s of ['a_', 'SELECT x FROM ', "'", 'password=', 'eyJ'.padEnd(20, 'a')]) scanText(s.repeat(200000), 'a.js');
  assert.ok(Date.now() - t < 4000, `${Date.now() - t}ms`);
});
