// Scanner core. No dependencies and no file or network access, so the same
// code runs in the command line tool and in the browser.

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];

const CODE = /\.(m?[jt]sx?|cjs|py|rb|php|go|java|kt|rs|cs|swift|vue|svelte)$/i;
const JS = /\.(m?[jt]sx?|cjs|vue|svelte)$/i;
const PY = /\.py$/i;
const DOCKER = /(^|\/)(Dockerfile|Containerfile)([.\w-]*)$|\.dockerfile$/i;
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

const secret = (id, title, re, fix, extra = {}) => ({ id, title, re, fix, kind: 'secret', severity: 'critical', ...extra });
const code = (id, title, severity, files, re, fix, extra = {}) => ({ id, title, severity, files, re, fix, kind: 'code', ...extra });
const ROTATE = 'Revoke this key with the provider, create a new one, and load it from an environment variable.';

// In each pattern, capture group 1 (when present) is the secret itself.
export const RULES = [
  secret('aws-access-key', 'AWS access key ID', /\b((?:AKIA|ASIA)[A-Z2-7]{16})\b/g, ROTATE),
  secret('github-token', 'GitHub token', /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g, ROTATE),
  secret('stripe-live-key', 'Stripe live key', /\b([sr]k_live_[A-Za-z0-9]{16,})\b/g, ROTATE),
  secret('anthropic-key', 'Anthropic API key', /\b(sk-ant-[A-Za-z0-9_-]{24,})/g, ROTATE),
  secret('openai-key', 'OpenAI API key', /\b(sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,})/g, ROTATE),
  secret('google-api-key', 'Google API key', /\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])/g, ROTATE, { severity: 'high' }),
  secret('slack-token', 'Slack token', /\b(xox[abprs]-[A-Za-z0-9-]{20,})/g, ROTATE),
  secret('private-key', 'Private key', /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----)/g, 'Replace this key pair and keep the private half out of the repository.'),
  secret('database-url', 'Database address with a password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/'"]*:([^\s@/'"]{3,})@/gi, 'Change the database password and load the address from an environment variable.', { placeholderCheck: true }),
  secret('jwt', 'JSON Web Token', /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g, 'End this session or token, then remove it from the code.', { severity: 'high' }),
  secret('generic-secret', 'Hard-coded password or key', /(?:^|[\s,{(;"'])(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)["']?\s*(?::|=(?!=|>))\s*["'`]([^"'`\s]{8,})["'`]/gi, ROTATE, { severity: 'high', placeholderCheck: true }),
  secret('env-secret', 'Secret in an environment file', /^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["']?([^\s"'#]{8,})/g, 'Do not commit .env files. Replace the value, and commit an .env.example with blank values instead.', { severity: 'high', files: /(^|\/)\.env(\.[\w-]+)?$/, skip: /example|sample|template/i, placeholderCheck: true }),

  code('js-eval', 'Runs text as code', 'high', JS, /(?<![.\w])(?:eval\s*\(|new\s+Function\s*\()/g, 'Parse the data (for example with JSON.parse) instead of running it.', { cwe: 'CWE-95' }),
  code('js-inner-html', 'Writes unescaped HTML', 'medium', JS, /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(?!\s*(?:''|""|``|'[^'$]*'\s*;|"[^"$]*"\s*;))|dangerouslySetInnerHTML|document\.write\s*\(/g, 'Use textContent, or clean the HTML with a trusted sanitizer first.', { cwe: 'CWE-79' }),
  code('js-command', 'Builds a shell command from variables', 'high', JS, /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)/g, 'Use execFile or spawn with an argument list and no shell.', { cwe: 'CWE-78' }),
  code('sql-join', 'Builds a database query from variables', 'high', CODE, /(?:`|["']|f["'])\s*(?:SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s.+\sSET|DELETE\s+FROM)\b[^;\n]*(?:\$\{|["']\s*\+|["']\s*%\s*[\w(]|(?<=f["'].*)\{\w)/gi, 'Use a parameterized query and pass values separately.', { cwe: 'CWE-89' }),
  code('tls-off', 'Certificate checks turned off', 'high', CODE, /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED["'\]]*\s*[=:]\s*["']?0|InsecureSkipVerify\s*:\s*true/g, 'Turn certificate checks back on, and trust a private certificate explicitly if needed.', { cwe: 'CWE-295' }),
  code('weak-hash', 'Weak hash (MD5 or SHA-1)', 'medium', CODE, /createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(/gi, 'Use SHA-256, or Argon2/bcrypt for passwords.', { cwe: 'CWE-328' }),
  code('weak-random', 'Predictable random value used as a secret', 'medium', JS, /(?:token|secret|password|session|otp|nonce)\w*\s*[:=][^;\n]*Math\.random\s*\(/gi, 'Use crypto.randomUUID or crypto.getRandomValues.', { cwe: 'CWE-338' }),
  code('cors-any', 'Any website may call this API', 'medium', CODE, /Access-Control-Allow-Origin["']\s*[,:]\s*["']\*|\bcors\s*\(\s*\)|allow_origins\s*=\s*\[\s*["']\*/gi, 'List the exact sites that should have access.', { cwe: 'CWE-942' }),
  code('jwt-unverified', 'Token accepted without a signature check', 'high', CODE, /algorithms?["']?\s*[:=]\s*\[?\s*["']none["']|verify_signature["']\s*:\s*False/gi, 'Require a fixed signing algorithm and verify every token.', { cwe: 'CWE-347' }),
  code('py-exec', 'Runs text as code', 'high', PY, /(?<![.\w])(?:eval|exec)\s*\(/g, 'Use ast.literal_eval or a real parser.', { cwe: 'CWE-95' }),
  code('py-shell', 'Runs a command through the shell', 'high', PY, /shell\s*=\s*True|os\.system\s*\(/g, 'Pass an argument list to subprocess.run without shell=True.', { cwe: 'CWE-78' }),
  code('py-pickle', 'Loads unsafe data', 'high', PY, /\bpickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)/g, 'Use JSON or yaml.safe_load.', { cwe: 'CWE-502' }),
  code('py-debug', 'Debug mode left on', 'medium', PY, /\bapp\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True/g, 'Read the debug setting from the environment and default it to off.', { cwe: 'CWE-489' }),

  code('docker-latest', 'Container image has no fixed version', 'low', DOCKER, /^\s*FROM\s+(?!scratch\b)(?:--\S+\s+)?[^\s@]+:latest\b|^\s*FROM\s+(?!scratch\b)(?:--\S+\s+)?[^\s:@$]+\s*$/gim, 'Pin a version, ideally with its sha256 digest.', { kind: 'config', cwe: 'CWE-1357' }),
  code('docker-pipe', 'Downloads and runs a script unchecked', 'high', DOCKER, /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/g, 'Download a fixed version and verify its checksum before running it.', { kind: 'config', cwe: 'CWE-494' }),
  code('gha-unpinned', 'GitHub Action can change without notice', 'low', WORKFLOW, /uses:\s*["']?(?!actions\/|github\/|\.\/)[\w.-]+\/[\w./-]+@(?![0-9a-f]{40}\b)\S+/g, 'Pin outside actions to a full commit ID.', { kind: 'config', cwe: 'CWE-829' }),
  code('gha-injection', 'Workflow runs text from strangers', 'critical', WORKFLOW, /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body|head\.ref)|head_ref)\b[^}]*\}\}/g, 'Put the value in env: and use "$NAME" in the script.', { kind: 'config', cwe: 'CWE-78', ignoreLine: /^\s*(?!run\b|-)[A-Z_][A-Z0-9_]*:\s/ }),
  code('gha-write-all', 'Workflow has write access to everything', 'medium', WORKFLOW, /permissions:\s*write-all/g, 'Grant only the permissions each job needs.', { kind: 'config', cwe: 'CWE-250' }),
];

const PLACEHOLDER = /^(?:x{4,}|\*{3,}|\.{3,}|<.*>|\$\{?.*|%.*%|\{\{.*\}\}|process\.env.*|(?:your|my|the)[-_ ].*|.*(?:example|placeholder|changeme|change-me|dummy|redacted|not-?a-?real).*|password|pass|user|undefined|null)$/i;

export function entropy(text) {
  const counts = new Map();
  for (const c of text) counts.set(c, (counts.get(c) ?? 0) + 1);
  return [...counts.values()].reduce((h, n) => h - (n / text.length) * Math.log2(n / text.length), 0);
}

export function redact(value) {
  if (value.startsWith('-----BEGIN')) return '[private key]';
  return value.length < 12 ? '••••••' : `${value.slice(0, 4)}••••••`;
}

const commentOnly = (line, path) =>
  (PY.test(path) || DOCKER.test(path) || WORKFLOW.test(path)) ? /^\s*#/.test(line) : /^\s*(?:\/\/|\*|\/\*)/.test(line);

// Hide every secret on a line, including ones found by other rules.
export function safeLine(line, path = '') {
  let out = line;
  for (const rule of RULES) {
    if (rule.kind !== 'secret' || (rule.files && !rule.files.test(path))) continue;
    out = out.replace(new RegExp(rule.re.source, rule.re.flags), (m, value) => value ? m.replace(value, redact(value)) : m);
  }
  return out.trim().slice(0, 220);
}

export function scanText(text, path = 'input.js') {
  const findings = [];
  text.split(/\r?\n/).forEach((line, i, lines) => {
    if (line.length > 20000) line = line.slice(0, 20000);
    if (/latchkey:ignore(?!-)/.test(line) || /latchkey:ignore-next/.test(lines[i - 1] ?? '')) return;
    const taken = [];
    for (const rule of RULES) {
      if (rule.files && !rule.files.test(path)) continue;
      if (rule.skip?.test(path)) continue;
      if (rule.ignoreLine?.test(line)) continue;
      if (rule.kind !== 'secret' && commentOnly(line, path)) continue;
      for (const match of line.matchAll(new RegExp(rule.re.source, rule.re.flags))) {
        const value = match[1];
        if (rule.kind === 'secret') {
          if (rule.placeholderCheck && PLACEHOLDER.test(value)) continue;
          if (rule.id === 'generic-secret' && entropy(value) < 2.8) continue;
          // The first, most specific secret rule wins for each value.
          if (taken.some((v) => v.includes(value) || value.includes(v))) continue;
          taken.push(value);
        }
        const start = value ? match.index + match[0].indexOf(value) : match.index;
        findings.push({
          rule: rule.id, title: rule.title, severity: rule.severity, kind: rule.kind,
          cwe: rule.cwe ?? 'CWE-798', path, line: i + 1, column: start + 1,
          excerpt: safeLine(line, path), fix: rule.fix,
        });
      }
    }
  });
  return findings;
}

export const rank = (f) => SEVERITIES.indexOf(f.severity ?? f);
export const sortFindings = (list) =>
  [...list].sort((a, b) => rank(b) - rank(a) || a.path.localeCompare(b.path) || a.line - b.line);

export function toSarif(findings) {
  const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'Latchkey', informationUri: 'https://github.com/abdur4430/latchkey',
        rules: RULES.map((r) => ({ id: r.id, shortDescription: { text: r.title }, help: { text: r.fix } })),
      } },
      results: findings.map((f) => ({
        ruleId: f.rule, level: level[f.severity], message: { text: `${f.title}. ${f.fix}` },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: f.path.split('/').map(encodeURIComponent).join('/') },
          region: { startLine: f.line, startColumn: f.column },
        } }],
      })),
    }],
  };
}
