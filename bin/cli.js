#!/usr/bin/env node
/**
 * quantum-readiness-check CLI
 *   quantum-readiness-check example.com [more.com ...] [--json] [--lang it] [--fail-under B]
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import { parseArgs } from 'node:util';
import { runCheck, InputError } from '../src/index.js';

const HELP = `Usage: quantum-readiness-check <domain> [<domain> ...] [options]

Checks whether a website accepts hybrid post-quantum TLS key exchange
(X25519MLKEM768) and grades its readiness from A to F.

Options:
  --json              print the full report as JSON
  --lang <en|it>      language of findings (default: en)
  --fail-under <A-F>  exit with code 1 if any grade is worse or missing (useful in CI)
  --timeout <ms>      per-probe timeout (default: 6000)
  --allow-private     allow IPs, private addresses and ports other than 443
  --no-hosting        skip CDN / hosting detection
  -h, --help          show this help

Free online version: https://quantumera.it`;

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: 'boolean' },
      lang: { type: 'string', default: 'en' },
      'fail-under': { type: 'string' },
      timeout: { type: 'string' },
      'allow-private': { type: 'boolean' },
      'no-hosting': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
} catch (e) {
  console.error(e.message + '\n\n' + HELP);
  process.exit(2);
}
const { values: o, positionals: domains } = args;
if (o.help || !domains.length) {
  console.log(HELP);
  process.exit(o.help ? 0 : 2);
}

const ORDER = ['A', 'B', 'C', 'D', 'F'];
const failUnder = o['fail-under']?.toUpperCase();
if (failUnder && !ORDER.includes(failUnder)) {
  console.error('--fail-under must be one of A, B, C, D, F');
  process.exit(2);
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const ICON = { good: c(32, '✔'), warn: c(33, '!'), bad: c(31, '✘') };
const GRADE_COLOR = { A: 32, B: 32, C: 33, D: 31, F: 31, '?': 33 };

let exit = 0;
const results = [];
for (const d of domains) {
  try {
    const r = await runCheck(d, {
      lang: o.lang === 'it' ? 'it' : 'en',
      timeoutMs: o.timeout ? Number(o.timeout) : undefined,
      allowPrivate: o['allow-private'],
      detectHosting: !o['no-hosting'],
    });
    results.push(r);
    if (failUnder && (r.grade === '?' || ORDER.indexOf(r.grade) > ORDER.indexOf(failUnder))) exit = 1;
    if (o.json) continue;
    console.log(`\n${c(1, r.host)}  ${c(GRADE_COLOR[r.grade], c(1, r.grade === '?' ? 'No grade' : `Grade ${r.grade}`))}${r.grade === '?' ? '' : ` (${r.score}/100)`}`);
    console.log(`  ${r.summary}`);
    for (const f of r.findings) console.log(`  ${ICON[f.level]} ${f.title}`);
    const groups = Object.entries(r.pq).map(([g, v]) => `${g}=${v}`).join('  ');
    console.log(c(2, `  groups: ${groups}`));
    if (r.browser) console.log(c(2, `  with a current browser: ${r.browser}`));
    if (r.cert) console.log(c(2, `  tls: ${[r.cert.protocol, r.cert.cipher, r.cert.keyExchange && `kex=${r.cert.keyExchange}`].filter(Boolean).join(' ')}`));
    if (r.provider && r.provider.id !== 'unknown') console.log(c(2, `  runs on: ${r.provider.name} (via ${r.provider.via})`));
    if (r.guide) console.log(`  How to fix: ${r.guide}`);
  } catch (e) {
    exit = exit || 1;
    const msg = e instanceof InputError ? e.message : `check failed: ${e.message}`;
    if (o.json) results.push({ host: d, error: msg });
    else console.error(`\n${c(1, d)}  ${c(31, msg)}`);
  }
}
if (o.json) console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
else console.log(c(2, '\nFree online check and guides: https://quantumera.it'));
process.exit(exit);
