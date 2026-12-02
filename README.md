# Latchkey

Finds leaked keys, risky code and unsafe settings before you push. No dependencies.

**[Try it in your browser](https://abdur4430.github.io/latchkey/)**

## Use it

Needs Node 20 or newer.

```sh
git clone https://github.com/abdur4430/latchkey
node latchkey/src/cli.mjs path/to/project
node latchkey/src/cli.mjs --staged              # only what you are about to commit
node latchkey/src/cli.mjs . --format sarif --output report.sarif
```

Exit code: 0 means nothing at or above `--fail-on` (default `high`), 1 means something was found, 2 means an error.

As a GitHub Action (replace `COMMIT_ID` with a full commit ID):

```yaml
- uses: actions/checkout@v4
- uses: abdur4430/latchkey@COMMIT_ID
```

## What it checks

30 checks: 12 for leaked secrets, 13 for risky JavaScript, Python and other code, and 5 for Docker and GitHub Actions settings. Add `latchkey:ignore` in a comment to skip a line.

## AI second opinion

`--ai` asks an [Ollama](https://ollama.com) model on your computer whether each finding looks real.

- Detected secrets are masked before the model sees the line.
- The model may only add a note. It cannot hide a finding or change its level.
- It refuses to send code to any other computer.

The model can be wrong. In our own trial, it called a harmless MD5 file name "likely real".

## Limits

Checks look at one line at a time, so problems spread over several lines can be missed. Text files over 1 MB are listed but not scanned, and only the first 20,000 characters of a line are read. It does not check Git history. A clean result does not prove that code is safe.

Run the tests with `npm test`. MIT license.
