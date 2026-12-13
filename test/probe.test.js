// Local tests: start TLS servers with different configurations and check the verdict.
// Needs the `openssl` command to create throwaway certificates.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { probeGroup, inspectCertificate, buildReport, GROUPS, parseTarget, isPublicIP, fromHeaders, fromNameservers, fromServer, guideUrl } from '../src/index.js';

let dir;
const certs = {};
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qrc-'));
  const mk = (name, keyArgs) => {
    execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', ...keyArgs, '-keyout', `${dir}/${name}.key`, '-out', `${dir}/${name}.crt`, '-days', '30', '-subj', '/CN=test.example'], { stdio: 'ignore' });
    certs[name] = { key: fs.readFileSync(`${dir}/${name}.key`), cert: fs.readFileSync(`${dir}/${name}.crt`) };
  };
  mk('ec', ['ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']);
  mk('rsa', ['rsa:2048']);
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const mlkemAvailable = (() => {
  try {
    tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' });
    return true;
  } catch {
    return false;
  }
})();

async function scan(opts) {
  const srv = tls.createServer(opts, (s) => s.end());
  srv.on('tlsClientError', () => {});
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const names = Object.keys(GROUPS);
    const res = await Promise.all(names.map((n) => probeGroup('127.0.0.1', 'test.example', GROUPS[n], 3000, port)));
    const pq = Object.fromEntries(names.map((n, i) => [n, res[i]]));
    const cert = await inspectCertificate('127.0.0.1', 'test.example', 3000, port).catch(() => null);
    return { pq, cert, report: buildReport('test.example', pq, cert) };
  } finally {
    srv.close();
  }
}

test('hybrid PQ + ECDSA server', { skip: !mlkemAvailable && 'Node/OpenSSL without ML-KEM (needs OpenSSL 3.5+)' }, async () => {
  const { pq, cert, report } = await scan({ ...certs.ec, ecdhCurve: 'X25519MLKEM768:X25519' });
  assert.equal(pq.X25519MLKEM768, 'supported');
  assert.equal(pq.x25519, 'supported');
  assert.equal(pq.SecP256r1MLKEM768, 'not_supported');
  assert.equal(cert.keyType, 'EC');
  assert.equal(report.hybridPq, true);
  assert.ok(report.findings.some((f) => f.id === 'kex-pq'));
});

test('classical only + RSA server', async () => {
  const { pq, cert, report } = await scan({ ...certs.rsa, ecdhCurve: 'X25519:P-256' });
  assert.equal(pq.X25519MLKEM768, 'not_supported');
  assert.equal(pq.x25519, 'supported');
  assert.equal(cert.keyType, 'RSA');
  assert.equal(cert.keyBits, 2048);
  assert.equal(report.hybridPq, false);
  assert.ok(report.findings.some((f) => f.id === 'kex-classic'));
  // self-signed: not trusted
  assert.ok(report.findings.some((f) => f.id === 'cert-trust'));
});

test('TLS 1.2-only server', async () => {
  const { pq, report } = await scan({ ...certs.rsa, maxVersion: 'TLSv1.2' });
  assert.equal(pq.X25519MLKEM768, 'not_supported');
  assert.equal(pq.x25519, 'not_supported');
  assert.ok(report.findings.some((f) => f.id === 'tls13' && f.level === 'bad'));
});

test('grading', () => {
  const cert = { protocol: 'TLSv1.3', keyType: 'EC', curve: 'prime256v1', keyBits: null, trusted: true, hostnameMatch: true, daysLeft: 60 };
  const pq = { X25519MLKEM768: 'supported', SecP256r1MLKEM768: 'not_supported', X25519Kyber768Draft00: 'not_supported', x25519: 'supported' };
  assert.equal(buildReport('a.example', pq, cert).grade, 'A');
  assert.equal(buildReport('a.example', { ...pq, X25519MLKEM768: 'not_supported' }, cert).grade, 'D');
  assert.equal(buildReport('a.example', { ...pq, X25519MLKEM768: 'error', x25519: 'error' }, null).grade, 'F');
  assert.match(buildReport('a.example', pq, cert, { lang: 'it' }).summary, /Ottimo/);
});

test('input validation blocks SSRF targets', () => {
  for (const b of ['localhost', '127.0.0.1', 'http://10.0.0.1', 'foo', 'x.internal', 'example.com:8443', ''])
    assert.throws(() => parseTarget(b), `should reject ${b}`);
  assert.equal(parseTarget('https://www.Example.com/path?q=1').host, 'www.example.com');
  assert.deepEqual(parseTarget('127.0.0.1:8443', { allowPrivate: true }), { host: '127.0.0.1', port: 8443 });
  for (const ip of ['10.1.2.3', '192.168.1.1', '127.0.0.1', '::1', 'fd00::1', '169.254.169.254', '::ffff:10.0.0.1', '100.64.0.1'])
    assert.equal(isPublicIP(ip), false, ip);
  for (const ip of ['104.16.1.1', '192.0.78.9', '2606:4700::1']) assert.equal(isPublicIP(ip), true, ip);
});

test('hosting detection', () => {
  assert.equal(fromHeaders({ 'cf-ray': 'x', server: 'cloudflare' }).id, 'cloudflare');
  assert.equal(fromHeaders({ 'x-vercel-id': 'x' }).category, 'platform');
  assert.equal(fromNameservers(['ns1.siteground.net.']).id, 'siteground');
  assert.equal(fromServer('nginx/1.25').id, 'nginx');
  assert.equal(fromServer(''), undefined);
  assert.equal(guideUrl({ category: 'platform' }), 'https://quantumera.it/diventa-quantum-safe/#piattaforme');
});
