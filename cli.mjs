#!/usr/bin/env node
/**
 * Command-line entry point: `npx github:johnInarti/pqc-readiness-action [folder] [options]`.
 *
 * It only reads the arguments and then loads scan.mjs, the same scanner the GitHub Action runs. It
 * exists because scan.mjs ignores what it does not recognise: `--help` ran a scan, and a mistyped
 * `--fail-on-increse` passed green. Here an unknown option stops with exit code 2.
 *
 * There is no `--seal` here, and PQC_SEAL is ignored: this command has no option that sends anything.
 */
import fs from 'node:fs';
import process from 'node:process';

const VALUE = {
  output: ['FILE', 'CycloneDX inventory (default: cbom.json)'],
  report: ['FILE', 'also write a Markdown report a person can read'],
  sarif: ['FILE', 'also write SARIF for code-scanning tools'],
  profile: ['LIST', 'national guides to compare with, or "all"'],
  advisory: ['ID', 'go through an advisory item by item: nsa-immediate-actions'],
  baseline: ['FILE', 'file with the frozen counts per family'],
  badge: ['FILE', 'also write a shields.io badge file'],
  'calendar-as-of': ['DATE', 'with --calendar, count from this date (YYYY-MM-DD)'],
  'evidence-cbom': ['FILE', 'also write the inventory with the origin of each component'],
  declarations: ['FILE', 'with --evidence-cbom, vendor declarations (JSON)'],
  verifications: ['FILE', 'with --evidence-cbom, device tests (JSON)'],
};
const FLAG = {
  calendar: 'add the dated deprecation calendar',
  'write-baseline': 'freeze the current counts into --baseline',
  'fail-on-increase': 'exit 1 if a family goes up against --baseline',
  'fail-on-findings': 'exit 1 if anything vulnerable is found',
  'evidence-timestamp': 'with --evidence-cbom, add the date and a serial number',
};

function help() {
  const row = (left, text) => `  ${left.padEnd(26)}${text}`;
  return [
    'PQC Readiness Scan: finds quantum-vulnerable cryptography in a folder.',
    'It runs on this machine and uploads nothing.', '',
    'Usage: pqc-readiness-scan [folder] [options]', '',
    'The folder defaults to the current one. Files are written in the current folder.', '',
    ...Object.entries(VALUE).map(([k, [v, t]]) => row(`--${k}=${v}`, t)),
    ...Object.entries(FLAG).map(([k, t]) => row(`--${k}`, t)),
    row('--help, --version', 'show this text, or the version'), '',
    'Exit codes: 0 scan finished, 1 a --fail-on-* gate stopped it, 2 wrong use or incomplete.',
    'Zero findings means nothing matched, not that you are safe.',
  ].join('\n');
}
function fail(message) {
  // The argument comes from outside: control characters must not reach the terminal.
  console.error(`${message.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?')}\nRun with --help to see the options.`);
  process.exit(2);
}

const given = process.argv.slice(2);
const set = new Map();
const put = (name, value) => { if (set.has(name)) fail(`--${name} was given twice.`); set.set(name, value); };
for (let i = 0; i < given.length; i++) {
  const a = given[i];
  if (a === '--help' || a === '-h') { console.log(help()); process.exit(0); }
  if (a === '--version' || a === '-v') {
    console.log(JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version); process.exit(0);
  }
  if (!a.startsWith('-')) { if (set.has('path')) fail(`Only one folder at a time. Unexpected: ${a}`); put('path', a); continue; }
  const [, name, value] = /^--([a-z-]+)(?:=([\s\S]*))?$/.exec(a) || [];
  if (Object.hasOwn(FLAG, name ?? '')) {
    if (value !== undefined && value !== 'true' && value !== 'false') fail(`--${name} takes no value, or true/false.`);
    put(name, value ?? 'true');
  } else if (name === 'path' || Object.hasOwn(VALUE, name ?? '')) {
    const v = value ?? given[++i];
    if (!v || (value === undefined && v.startsWith('-'))) fail(`--${name} needs a value.`);
    put(name, v);
  } else fail(`Unknown option: ${a}`);
}
const folder = set.get('path') ?? '.';
if (!fs.statSync(folder, { throwIfNoEntry: false })?.isDirectory()) fail(`Not a folder: ${folder}`);

try { fs.accessSync('.', fs.constants.W_OK); } catch { fail(`Cannot write in ${process.cwd()}. Run it from a folder you can write in and give the project as an argument.`); }

// scan.mjs lets PQC_* variables win over arguments, which is right in the Action. In a terminal what
// was typed decides, so a variable left over in the shell cannot change or switch off a gate.
for (const k of Object.keys(process.env)) if (/^PQC_/i.test(k) && k.toUpperCase() !== 'PQC_TIMEOUT_MS') delete process.env[k];
process.argv = [process.argv[0], process.argv[1], ...[...set].map(([k, v]) => `--${k}=${v}`)];
globalThis.PQC_CLI = true;   // only changes "in your runner" to "on this machine"
await import('./scan.mjs');
