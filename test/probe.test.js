// Local tests: start TLS servers with different configurations and check the verdict.
// Needs the `openssl` command to create throwaway certificates.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { X509Certificate, createHash } from 'node:crypto';
import { probeGroup, inspectCertificate, inspectCertificates, buildReport, chainCas, p256Status, GROUPS, parseTarget, isPublicIP, fromHeaders, fromNameservers, fromServer, guideUrl } from '../src/index.js';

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

// root (P-384) -> intermediate (given curve) -> leaf (P-256)
function makeChain(name, intCurve) {
  const p = path.join(dir, name);
  const ossl = (...a) => execFileSync('openssl', a, { stdio: 'ignore' });
  const newKey = (c) => ['-nodes', '-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${c}`];
  fs.writeFileSync(`${p}.ca`, 'basicConstraints=critical,CA:TRUE');
  ossl('req', '-x509', ...newKey('secp384r1'), '-keyout', `${p}-root.key`, '-out', `${p}-root.crt`, '-days', '900', '-subj', '/CN=Test Root');
  ossl('req', ...newKey(intCurve), '-keyout', `${p}-int.key`, '-out', `${p}-int.csr`, '-subj', '/CN=Test Intermediate');
  ossl('x509', '-req', '-in', `${p}-int.csr`, '-CA', `${p}-root.crt`, '-CAkey', `${p}-root.key`, '-CAcreateserial', '-days', '800', '-extfile', `${p}.ca`, '-out', `${p}-int.crt`);
  ossl('req', ...newKey('prime256v1'), '-keyout', `${p}.key`, '-out', `${p}.csr`, '-subj', '/CN=test.example');
  ossl('x509', '-req', '-in', `${p}.csr`, '-CA', `${p}-int.crt`, '-CAkey', `${p}-int.key`, '-CAcreateserial', '-days', '30', '-out', `${p}.crt`);
  const read = (s) => fs.readFileSync(`${p}${s}`, 'utf8');
  return { key: read('.key'), cert: read('.crt') + read('-int.crt') + read('-root.crt'), root: read('-root.crt'), int: read('-int.crt') };
}

test('certificate chain: CA keys, leaf excluded', async () => {
  const bad = (await scan(makeChain('p256', 'prime256v1'))).cert;
  assert.deepEqual(bad.chain.map((c) => [c.name, c.curve]), [['Test Intermediate', 'prime256v1'], ['Test Root', 'secp384r1']]);
  const ok = (await scan(makeChain('p384', 'secp384r1'))).cert;
  assert.equal(ok.curve, 'prime256v1'); // the leaf key does not count
  assert.ok(ok.chain.every((c) => c.curve === 'secp384r1'));
  // self-signed private chains are not covered by the browser block
  assert.equal(p256Status(bad), null);
  assert.equal(p256Status({ ...bad, trusted: true }).ca, 'Test Intermediate');
  assert.equal(p256Status({ ...ok, trusted: true }).ca, null);
});

test('chain stops at the first trusted root (cross-certificates beyond it are ignored)', () => {
  const { root, int } = makeChain('cross', 'secp384r1');
  const node = (pem, issuerCertificate) => {
    const x = new X509Certificate(pem);
    return { raw: x.raw, fingerprint256: x.fingerprint256, subject: { CN: x.subject }, issuerCertificate };
  };
  const old = node(certs.ec.cert); // a P-256 root that cross-signs the P-384 one
  const leaf = { fingerprint256: 'leaf', issuerCertificate: node(int, node(root, old)) };
  const anchor = createHash('sha256').update(new X509Certificate(root).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  assert.equal(chainCas(leaf, new Set()).length, 3);
  assert.equal(chainCas(leaf, new Set([anchor])).length, 2);
});

for (const maxVersion of ['TLSv1.3', 'TLSv1.2'])
  test(`server with an RSA and an ECDSA certificate (${maxVersion})`, async () => {
    const ec = makeChain(`dual-${maxVersion}`, 'prime256v1');
    const srv = tls.createServer({ key: [certs.rsa.key, ec.key], cert: [certs.rsa.cert, ec.cert], sigalgs: 'rsa_pss_rsae_sha256:RSA+SHA256:ecdsa_secp256r1_sha256', honorCipherOrder: true, ciphers: 'TLS_AES_256_GCM_SHA384:ECDHE+aRSA:ECDHE+aECDSA', maxVersion }, (s) => s.end());
    srv.on('tlsClientError', () => {});
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const cert = await inspectCertificates('127.0.0.1', 'test.example', 3000, srv.address().port).finally(() => srv.close());
    const all = [cert, ...cert.others];
    assert.deepEqual(all.map((c) => c.keyType).sort(), ['EC', 'RSA']);
    assert.equal(all.find((c) => c.keyType === 'EC').chain[0].name, 'Test Intermediate');
  });

test('P-256 status with two certificates', () => {
  const mk = (keyType, curve, validTo) => ({ keyType, trusted: true, validTo, chain: [{ name: `${keyType} CA`, keyType, keyBits: null, curve }] });
  const rsa = mk('RSA', null, '2027-05-01T00:00:00Z');
  const ec = mk('EC', 'prime256v1', '2027-02-01T00:00:00Z');
  assert.deepEqual(p256Status({ ...rsa, others: [ec] }), { ca: 'EC CA', validAtCutoff: false, which: 'ECDSA' });
  assert.equal(p256Status({ ...rsa, others: [mk('EC', 'secp384r1', null)] }).ca, null);
  assert.equal(p256Status(ec).which, null);
});

test('P-256 CA finding', () => {
  const pq = { X25519MLKEM768: 'supported', SecP256r1MLKEM768: 'not_supported', X25519Kyber768Draft00: 'not_supported', x25519: 'supported' };
  const base = { protocol: 'TLSv1.3', keyType: 'EC', curve: 'prime256v1', keyBits: null, trusted: true, hostnameMatch: true, daysLeft: 60 };
  const ca = (curve) => [{ name: 'Some CA', keyType: 'EC', keyBits: null, curve }];
  const level = (cert) => buildReport('a.example', pq, cert).findings.find((f) => f.id === 'cert-p256')?.level;
  assert.equal(level({ ...base, chain: ca('prime256v1'), validTo: '2027-03-15T00:00:00Z' }), 'bad');
  assert.equal(level({ ...base, chain: ca('prime256v1'), validTo: '2027-03-14T23:59:59Z' }), 'warn');
  assert.equal(level({ ...base, chain: ca('secp384r1'), validTo: '2027-05-01T00:00:00Z' }), 'good');
  assert.equal(level({ ...base, trusted: false, chain: ca('prime256v1'), validTo: '2027-05-01T00:00:00Z' }), undefined);
  assert.equal(level({ ...base, validTo: '2027-05-01T00:00:00Z' }), undefined);
  assert.equal(buildReport('a.example', pq, { ...base, chain: ca('prime256v1'), validTo: '2027-05-01T00:00:00Z' }).grade, 'A');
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
