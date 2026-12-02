#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, join, relative, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { SEVERITIES, rank, scanText, sortFindings, toSarif } from './engine.mjs';
import { triage } from './ai.mjs';

const HELP = `Latchkey: find leaked secrets, risky code and unsafe settings.

  latchkey [path]              scan a folder or file (default: this folder)
  --staged                     scan only what is staged in Git
  --format text|json|sarif     output format (default: text)
  --output FILE                write the report to a file
  --fail-on low|medium|high|critical|none   exit code 1 at this level (default: high)
  --ai [--model NAME]          ask a model on this computer about each finding
  --help`;
const SKIP = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'vendor', 'venv', '.venv', '__pycache__', 'coverage', 'target']);
const MAX = 1024 * 1024;
const clean = (s) => s.replace(/[\u0000-\u001f\u007f-\u009f]/g, '');

const git = (args, cwd) => execFileSync('git', args, { cwd, maxBuffer: 256 * MAX, stdio: ['ignore', 'pipe', 'ignore'] });

function* walk(path) {
  const info = lstatSync(path);
  if (info.isSymbolicLink()) return; // never leave the chosen folder
  if (info.isDirectory()) {
    for (const name of readdirSync(path)) if (!SKIP.has(name)) yield* walk(join(path, name));
  } else if (info.isFile()) yield { path, size: info.size };
}

function* inputs(root, staged, skipped) {
  if (staged) {
    const list = git(['diff', '--cached', '--name-only', '--diff-filter=ACMR', '--relative', '-z'], root).toString().split('\0').filter(Boolean);
    for (const name of list) {
      let data;
      try { data = git(['show', `:./${name}`], root); } catch { skipped.push(name); continue; }
      if (data.length > MAX) { skipped.push(name); continue; }
      yield { name, data };
    }
    return;
  }
  for (const { path, size } of walk(root)) {
    const name = (relative(root, path) || basename(path)).split(sep).join('/');
    if (size > MAX) { skipped.push(name); continue; }
    try { yield { name, data: readFileSync(path) }; } catch { skipped.push(name); }
  }
}

async function main() {
  const { values: o, positionals } = parseArgs({ allowPositionals: true, options: {
    staged: { type: 'boolean' }, format: { type: 'string', default: 'text' }, output: { type: 'string' },
    'fail-on': { type: 'string', default: 'high' }, ai: { type: 'boolean' }, model: { type: 'string', default: 'qwen2.5:7b' },
    help: { type: 'boolean', short: 'h' },
  } });
  if (o.help) return console.log(HELP);
  if (!['text', 'json', 'sarif'].includes(o.format)) throw new Error(`Unknown format "${o.format}".`);
  if (![...SEVERITIES, 'none'].includes(o['fail-on'])) throw new Error(`Unknown level "${o['fail-on']}".`);
  if (positionals.length > 1) throw new Error('Give one path at a time.');

  const skipped = [];
  let files = 0, found = [];
  for (const { name, data } of inputs(positionals[0] ?? '.', o.staged, skipped)) {
    if (data.subarray(0, 8000).includes(0)) continue; // binary file
    files++;
    found.push(...scanText(data.toString('utf8'), name));
  }
  found = sortFindings(found);

  if (o.ai) for (const f of found) {
    try { f.ai = await triage(f, { model: o.model }); }
    catch (e) { console.error(`AI review stopped: ${e.message} The scan results below are complete.`); break; }
  }

  let report;
  if (o.format === 'json') report = JSON.stringify({ files, skipped, findings: found }, null, 2);
  else if (o.format === 'sarif') report = JSON.stringify(toSarif(found), null, 2);
  else report = [
    ...found.map((f) => [`${f.severity.toUpperCase().padEnd(8)} ${clean(f.path)}:${f.line}:${f.column}  ${f.title}`,
      `         ${clean(f.excerpt)}`, `         Fix: ${f.fix}`,
      ...(f.ai ? [`         AI (${f.ai.verdict}): ${f.ai.reason}`] : [])].join('\n')),
    `${found.length} finding${found.length === 1 ? '' : 's'} in ${files} file${files === 1 ? '' : 's'}.`,
    ...(skipped.length ? [`Not scanned (too large or unreadable): ${skipped.map(clean).join(', ')}`] : []),
  ].join('\n\n');

  if (o.output) writeFileSync(o.output, report + '\n'); else console.log(report);
  if (o['fail-on'] !== 'none' && found.some((f) => rank(f) >= rank(o['fail-on']))) process.exitCode = 1;
}

main().catch((e) => { console.error(`latchkey: ${e.message}`); process.exitCode = 2; });
