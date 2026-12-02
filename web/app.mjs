import { scanText, sortFindings, SEVERITIES } from '../src/engine.mjs';
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text ?? '', className: cls ?? '' });
// The example key is made up, and joined here so it is not stored whole.
const key = ['gh', 'p_', 'aB3dE5fG7hJ9kL2mN4pQ6rS8tV1wX3yZ5cD7'].join('');
const SAMPLE = `import express from 'express';
import { exec } from 'node:child_process';

const app = express();
app.use(cors());

const githubToken = "${key}";
const db = connect("postgres://admin:h7Gk2pQz9w@db.internal/shop");

app.get('/orders', async (req, res) => {
  const rows = await db.query(
    \`SELECT * FROM orders WHERE id = \${req.query.id}\`);
  res.json(rows);
});

app.post('/export', (req) => {
  exec(\`zip report.zip \${req.body.folder}\`);
});

const resetToken = Math.random().toString(36);
`;
let last = [];
function show(found, note) {
  last = sortFindings(found);
  const counts = [...SEVERITIES].reverse().map((s) => [s, last.filter((f) => f.severity === s).length]).filter(([, n]) => n);
  $('summary').textContent = last.length ? counts.map(([s, n]) => `${n} ${s}`).join(', ') : 'No known problems matched';
  $('list').replaceChildren(...last.map((f) => {
    const li = el('li'), h = el('h3');
    h.append(el('span', f.severity, `tag ${f.severity}`), document.createTextNode(f.title));
    li.append(h, el('p', `${f.path}, line ${f.line}`, 'where'), el('code', f.excerpt), el('p', f.fix));
    return li;
  }), ...(note ? [el('li', note)] : []));
  $('save').hidden = !last.length;
}
const scan = () => show(scanText($('code').value, $('name').value.trim() || 'input.js'));
const sample = () => { $('name').value = 'server.js'; $('code').value = SAMPLE; scan(); };
$('scan').onclick = scan;
$('sample').onclick = sample;
$('files').onchange = async (e) => {
  const found = [], skipped = [], files = [...e.target.files];
  for (const f of files) {
    if (f.size > 1048576) { skipped.push(f.name); continue; }
    const text = await f.text();
    if (text.includes('\0')) { skipped.push(f.name); continue; }
    found.push(...scanText(text, f.name));
    if (files.length === 1) { $('name').value = f.name; $('code').value = text; }
  }
  if (files.length > 1) $('code').value = `${files.length - skipped.length} files checked. See the results.`;
  show(found, skipped.length ? `Not checked (too large or not text): ${skipped.join(', ')}` : '');
  e.target.value = '';
};
$('save').onclick = () => {
  const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(last, null, 2)], { type: 'application/json' }));
  a.download = 'latchkey-report.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
sample();
