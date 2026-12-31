/**
 * TLS probes used by the Quantum Readiness Check.
 *
 * 1. probeGroup(): sends a raw TLS 1.3 ClientHello that offers ONE key-exchange
 *    group and an EMPTY key_share. A server that supports the group answers with a
 *    HelloRetryRequest selecting it; otherwise it closes with an alert or picks
 *    something else. This works regardless of the OpenSSL version on the client.
 * 2. probeBrowser(): offers the same groups and key shares as a current browser and reads
 *    which one the server picks. A server can accept post-quantum and still prefer classical.
 * 3. inspectCertificate(): a normal handshake with Node's tls module, to read the
 *    certificate (key type and size), negotiated TLS version and cipher.
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import { createHash, generateKeyPairSync, randomBytes, randomInt, X509Certificate } from 'node:crypto';

/** TLS NamedGroup code points (IANA). */
export const GROUPS = Object.freeze({
  X25519MLKEM768: 0x11ec,
  SecP256r1MLKEM768: 0x11eb,
  SecP384r1MLKEM1024: 0x11ed,
  X25519Kyber768Draft00: 0x6399,
  x25519: 0x001d,
});

/** Groups offered by default by current browsers (read from Chromium 159, December 2026), in order. */
const BROWSER_GROUPS = new Map([[0x11ec, 'X25519MLKEM768'], [0x001d, 'x25519'], [0x0017, 'secp256r1'], [0x0018, 'secp384r1']]);

// RFC 8446 §4.1.3: the special Random value that marks a HelloRetryRequest.
const HRR_RANDOM = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');

// ---------- Input validation (SSRF protection) ----------

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InputError';
  }
}

/**
 * Turns user input ("Example.com", "https://www.example.com/path") into a bare hostname.
 * By default only public DNS names on port 443 are accepted.
 * @param {string} input
 * @param {{ allowPrivate?: boolean }} [opts]
 * @returns {{ host: string, port: number }}
 */
export function parseTarget(input, opts = {}) {
  let s = String(input ?? '').trim().toLowerCase();
  if (!s) throw new InputError('Enter a domain name.');
  if (s.length > 253) throw new InputError('Domain name too long.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = 'https://' + s;
  let url;
  try {
    url = new URL(s);
  } catch {
    throw new InputError('Invalid domain name.');
  }
  const port = url.port ? Number(url.port) : 443;
  let host = url.hostname.replace(/\.$/, '');
  if (host.startsWith('[')) host = host.slice(1, -1);
  if (opts.allowPrivate) return { host, port };

  if (port !== 443) throw new InputError('Only port 443 is supported (use allowPrivate to override).');
  if (net.isIP(host)) throw new InputError('Enter a domain name, not an IP address.');
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(host))
    throw new InputError('Invalid domain name.');
  if (/(^|\.)(localhost|local|internal|intranet|lan|home|corp)$/.test(host)) throw new InputError('Domain not allowed.');
  return { host, port };
}

/** @deprecated kept for compatibility: returns only the hostname. */
export const normalizeHost = (input) => parseTarget(input).host;

function isPublicIPv4(ip) {
  const [a, b, c] = ip.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false; // 192.0.0.0/24, TEST-NET-1 (not all of 192.0/16)
  if ((a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false; // TEST-NET-2/3
  if (a === 198 && (b === 18 || b === 19)) return false; // benchmarking
  return true;
}
function isPublicIPv6(ip) {
  const s = ip.toLowerCase();
  if (s === '::' || s === '::1') return false;
  if (s.startsWith('::ffff:')) return isPublicIPv4(s.slice(7));
  if (/^f[cd]/.test(s) || /^fe[89ab]/.test(s) || s.startsWith('ff')) return false;
  return true;
}
/** True for globally routable unicast addresses. */
export function isPublicIP(ip) {
  const v = net.isIP(ip);
  return v === 4 ? isPublicIPv4(ip) : v === 6 ? isPublicIPv6(ip) : false;
}

/**
 * Resolves a host and refuses it if ANY address is non-public (DNS rebinding guard).
 * Returns the first IPv4 address, or the first address.
 */
export async function resolvePublicAll(host, opts = {}) {
  if (net.isIP(host)) {
    if (!opts.allowPrivate && !isPublicIP(host)) throw new InputError('The domain points to a non-public address.');
    return [host];
  }
  let addrs;
  try {
    addrs = await dns.lookup(host, { all: true });
  } catch {
    throw new InputError('The domain does not resolve (DNS).');
  }
  if (!addrs.length) throw new InputError('The domain does not resolve (DNS).');
  if (!opts.allowPrivate && addrs.some((a) => !isPublicIP(a.address)))
    throw new InputError('The domain points to a non-public address.');
  return [...new Set([...addrs.filter((a) => a.family === 4), ...addrs.filter((a) => a.family !== 4)].map((a) => a.address))];
}
/** The address to test: the first IPv4, otherwise the first one. */
export const resolvePublic = async (host, opts) => (await resolvePublicAll(host, opts))[0];

// ---------- Minimal TLS 1.3 ClientHello ----------

const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u24 = (n) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
const vec16 = (b) => Buffer.concat([u16(b.length), b]);
const ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);

const SIGALGS = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807];
const sniExt = (host) => (net.isIP(host) ? [] : [ext(0x0000, vec16(Buffer.concat([Buffer.from([0]), vec16(Buffer.from(host, 'ascii'))])))]);

function clientHelloRecord(version, ciphers, exts) {
  const body = Buffer.concat([
    u16(version),
    randomBytes(32),
    Buffer.from([32]),
    randomBytes(32), // legacy_session_id
    vec16(Buffer.concat(ciphers.map(u16))),
    Buffer.from([1, 0]), // compression: null
    vec16(Buffer.concat(exts)),
  ]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(hs.length), hs]);
}

/**
 * Builds a TLS 1.3-only ClientHello offering `groups`. Without `shares` the key_share is empty,
 * which forces a HelloRetryRequest from servers that support one of them.
 * @param {string} host SNI
 * @param {number[]} groups
 * @param {[group: number, key: Buffer][]} [shares]
 */
export function buildClientHello(host, groups, shares = []) {
  return clientHelloRecord(0x0303, [0x1301, 0x1302, 0x1303], [
    ...sniExt(host),
    ext(0x000a, vec16(Buffer.concat(groups.map(u16)))), // supported_groups
    ext(0x000d, vec16(Buffer.concat(SIGALGS.map(u16)))), // signature_algorithms
    ext(0x0010, vec16(Buffer.concat([Buffer.from([2]), Buffer.from('h2'), Buffer.from([8]), Buffer.from('http/1.1')]))), // ALPN
    ext(0x002b, Buffer.from([2, 0x03, 0x04])), // supported_versions: TLS 1.3 only
    ext(0x002d, Buffer.from([1, 1])), // psk_key_exchange_modes: psk_dhe_ke
    ext(0x0033, vec16(Buffer.concat(shares.map(([g, key]) => Buffer.concat([u16(g), vec16(key)]))))), // key_share
  ]);
}

/** Well-formed ML-KEM-768 public key (FIPS 203: 768 coefficients < 3329, 12 bits each, plus a seed). We stop at the first reply, so no private key is needed. */
function mlkem768PublicKey() {
  const out = Buffer.alloc(1184);
  for (let i = 0; i < 1152; i += 3) {
    const a = randomInt(3329);
    const b = randomInt(3329);
    out[i] = a & 0xff;
    out[i + 1] = (a >> 8) | ((b & 0x0f) << 4);
    out[i + 2] = b >> 4;
  }
  randomBytes(32).copy(out, 1152);
  return out;
}

/**
 * A real X25519 public key. 32 random bytes are not enough: most of the time they are not a point of the prime-order
 * subgroup, and servers that check it (Dec 2026: Azure Front Door) refuse the connection.
 */
const x25519PublicKey = () => Buffer.from(generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x, 'base64url');

/** ClientHello with the groups and key shares (X25519MLKEM768 and X25519) of a current browser. */
export function buildBrowserHello(host) {
  return buildClientHello(host, [...BROWSER_GROUPS.keys()], [
    [0x11ec, Buffer.concat([mlkem768PublicKey(), x25519PublicKey()])],
    [0x001d, x25519PublicKey()],
  ]);
}

/** ClientHello that accepts TLS 1.1 at most: an up-to-date server refuses it. */
export function buildOldTlsHello(host) {
  return clientHelloRecord(0x0302, [0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a], [
    ...sniExt(host),
    ext(0x000a, vec16(Buffer.concat([0x001d, 0x0017, 0x0018].map(u16)))),
    ext(0x000b, Buffer.from([1, 0])), // ec_point_formats: uncompressed
  ]);
}

/**
 * Parses the server's first message.
 * @returns {import('../index').FirstReply | null} null = need more bytes
 */
export function parseFirstReply(buf) {
  if (buf.length < 5) return null;
  const type = buf[0];
  const len = buf.readUInt16BE(3);
  if (type === 0x15) return { kind: 'refused' }; // alert (e.g. handshake_failure)
  if (type !== 0x16) return { kind: 'invalid' };
  if (buf.length < 5 + 4) return null;
  const hsLen = buf.readUIntBE(6, 3);
  if (buf[5] !== 2) return { kind: 'invalid' };
  if (buf.length < 9 + Math.min(hsLen, len - 4)) return null;
  const sh = buf.subarray(9, 9 + hsLen);
  if (sh.length < 38) return { kind: 'invalid' };
  const version = sh.readUInt16BE(0);
  const hrr = sh.subarray(2, 34).equals(HRR_RANDOM);
  let p = 34 + 1 + sh[34] + 2 + 1; // random, session id, cipher suite, compression
  let group = null;
  if (p + 2 <= sh.length) {
    const extEnd = Math.min(p + 2 + sh.readUInt16BE(p), sh.length);
    p += 2;
    while (p + 4 <= extEnd) {
      const l = sh.readUInt16BE(p + 2);
      if (sh.readUInt16BE(p) === 0x0033 && l >= 2 && p + 6 <= extEnd) group = sh.readUInt16BE(p + 4);
      p += 4 + l;
    }
  }
  return { kind: 'hello', version, hrr, group };
}

/**
 * Kept for compatibility: verdict on one group from the server's first message.
 * @returns {'supported'|'not_supported'|'error'|null} null = need more bytes
 */
export function parseServerResponse(buf, group) {
  const r = parseFirstReply(buf);
  return r && groupVerdict(r, group);
}

function groupVerdict(r, group) {
  if (r?.kind === 'refused') return 'not_supported';
  if (r?.kind !== 'hello') return 'error';
  if (r.group === group) return 'supported';
  // HelloRetryRequest or another group: not supported. ServerHello without key_share: unexpected
  return r.hrr || r.group !== null ? 'not_supported' : 'error';
}

/** Sends a ClientHello and reads the first reply. null = no answer (timeout or network error). */
function firstReply(ip, hello, timeoutMs, port) {
  return new Promise((resolve) => {
    let done = false;
    let buf = Buffer.alloc(0);
    const sock = net.connect({ host: ip, port });
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on('connect', () => sock.write(hello));
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const r = parseFirstReply(buf);
      if (r) finish(r);
    });
    sock.on('end', () => finish(buf.length ? parseFirstReply(buf) : { kind: 'refused' }));
    sock.on('error', () => finish(null));
  });
}

/**
 * Asks the server whether it accepts a single key-exchange group.
 * @param {string} ip address to connect to
 * @param {string} host SNI
 * @param {number} group NamedGroup code point (see GROUPS)
 * @returns {Promise<'supported'|'not_supported'|'error'>}
 */
export async function probeGroup(ip, host, group, timeoutMs = 6000, port = 443) {
  return groupVerdict(await firstReply(ip, buildClientHello(host, [group]), timeoutMs, port), group);
}

/**
 * Which group does the server pick with a current browser?
 * @returns {Promise<string|null>} group name, 'refused' if it refuses TLS 1.3, null if there was no useful answer
 */
export async function probeBrowser(ip, host, timeoutMs = 6000, port = 443) {
  const r = await firstReply(ip, buildBrowserHello(host), timeoutMs, port);
  if (r?.kind === 'refused') return 'refused';
  if (r?.kind !== 'hello') return null;
  return r.group === null ? null : (BROWSER_GROUPS.get(r.group) ?? null);
}

/**
 * Highest obsolete TLS version still accepted.
 * @returns {Promise<'TLSv1.1'|'TLSv1'|false|null>} false = refused, null = could not tell
 */
export async function probeOldTls(ip, host, timeoutMs = 6000, port = 443) {
  const r = await firstReply(ip, buildOldTlsHello(host), timeoutMs, port);
  if (r?.kind === 'refused') return false;
  if (r?.kind !== 'hello') return null;
  return r.version === 0x0302 ? 'TLSv1.1' : r.version === 0x0301 ? 'TLSv1' : false;
}

/** How many more addresses are tested besides the first. */
const MAX_NODES = 5;
/**
 * Tests the site, then the other addresses behind the same name with the two checks that decide the grade: a visitor can
 * land on any of them, so one server left behind is enough for the site not to be protected. Silent addresses are not judged.
 */
export async function probeSite(ips, host, port = 443, timeoutMs = 6000) {
  const main = await probeServer(ips[0], host, port, timeoutMs);
  const rest = ips.slice(1, 1 + MAX_NODES);
  if (!rest.length || !main.browser || !main.cert) return main;
  const ms = Math.min(timeoutMs, 3000);
  const isPq = (b) => b === 'X25519MLKEM768';
  const others = await Promise.all(rest.map(async (ip) => {
    const [first, cert] = await Promise.all([probeBrowser(ip, host, ms, port), inspectCertificate(ip, host, ms, port).catch(() => null)]);
    // An answer that differs from the first server changes the grade: ask twice
    const browser = first && isPq(first) !== isPq(main.browser) ? await probeBrowser(ip, host, ms, port) : first;
    return { browser, cert };
  }));
  // A refusal means "classic" only if the server stops at TLS 1.2: with TLS 1.3 it refused our probe, not post-quantum
  const read = [{ browser: main.browser, cert: main.cert }, ...others]
    .filter((o) => o.browser && (o.browser !== 'refused' || (o.cert && o.cert.protocol !== 'TLSv1.3')))
    .map((o) => o.browser);
  const bad = certRejected(main.cert) ? undefined : others.find((o) => o.cert && certRejected(o.cert))?.cert;
  return { ...main, cert: bad ?? main.cert, nodes: { tested: read.length, classic: read.filter((b) => !isPq(b)).length } };
}

/**
 * Runs every TLS probe on a server. Missing answers that matter for the grade are retried once.
 * @returns {Promise<import('../index').Probes & { cert: import('../index').CertInfo | null }>}
 */
export async function probeServer(ip, host, port = 443, timeoutMs = 6000) {
  const group = (n, ms = timeoutMs) => probeGroup(ip, host, GROUPS[n], ms, port);
  const certs = (ms = timeoutMs + 2000) => inspectCertificates(ip, host, ms, port).catch(() => null);
  const retryMs = Math.min(timeoutMs, 4000);
  let [browser, X25519MLKEM768, x25519, cert] = await Promise.all([probeBrowser(ip, host, timeoutMs, port), group('X25519MLKEM768'), group('x25519'), certs()]);
  const only12 = () => !!cert && cert.protocol !== 'TLSv1.3' && browser !== 'X25519MLKEM768' && x25519 !== 'supported' && X25519MLKEM768 !== 'supported';
  // It refuses the browser-like hello but accepts X25519MLKEM768 alone: the two answers do not add up, ask again
  if (browser === 'refused' && X25519MLKEM768 === 'supported') browser = null;
  if (!only12() && (!cert || !browser || X25519MLKEM768 === 'error')) {
    [browser, X25519MLKEM768, x25519, cert] = await Promise.all([
      browser ?? probeBrowser(ip, host, retryMs, port),
      X25519MLKEM768 === 'error' ? group('X25519MLKEM768', retryMs) : X25519MLKEM768,
      x25519 === 'error' ? group('x25519', retryMs) : x25519,
      cert ?? certs(retryMs),
    ]);
  }
  if (browser === 'X25519MLKEM768') X25519MLKEM768 = 'supported';
  const extraMs = Math.min(timeoutMs, 3000); // extra information: not worth a long wait
  const tls13 = !only12() && (!!cert || x25519 === 'supported' || X25519MLKEM768 === 'supported' || (!!browser && browser !== 'refused'));
  const none = 'not_supported';
  const [SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00, oldTls] = await Promise.all([
    tls13 ? group('SecP256r1MLKEM768', extraMs) : none,
    tls13 ? group('SecP384r1MLKEM1024', extraMs) : none,
    tls13 && X25519MLKEM768 !== 'supported' ? group('X25519Kyber768Draft00', extraMs) : none,
    probeOldTls(ip, host, extraMs, port),
  ]);
  return { pq: { X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00, x25519 }, browser, oldTls, cert };
}

// ---------- Certificate chain: P-256 CAs ----------

/** From this moment Chrome, Edge and Firefox reject public chains that contain an ECDSA P-256 CA key. */
export const P256_CA_CUTOFF = '2027-03-15T00:00:00Z';

const caInfo = (x, name) => {
  const d = x.publicKey.asymmetricKeyDetails ?? {};
  return { name: name.slice(0, 100), keyType: (x.publicKey.asymmetricKeyType ?? 'unknown').toUpperCase(), keyBits: d.modulusLength ?? null, curve: d.namedCurve ?? null };
};

const spkiHash = (x) => createHash('sha256').update(x.publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
let anchorCache;
/** Keys of the public roots bundled with Node (Mozilla's list). */
function publicAnchors() {
  if (!anchorCache) {
    anchorCache = new Set();
    for (const pem of tls.rootCertificates) {
      try {
        anchorCache.add(spkiHash(new X509Certificate(pem)));
      } catch {
        // unreadable root: skip it
      }
    }
  }
  return anchorCache;
}

/**
 * CAs above the site certificate, from the issuer up to the root (the leaf is excluded).
 * Stops at the first public root: a cross-certificate sent beyond that point is not
 * needed by browsers to trust the site.
 * @param {import('node:tls').DetailedPeerCertificate} leaf from getPeerCertificate(true)
 * @param {Set<string>} [anchors] SHA-256 hashes of trusted root public keys (SPKI)
 */
export function chainCas(leaf, anchors = publicAnchors()) {
  const out = [];
  let prev = leaf;
  let cur = leaf.issuerCertificate;
  while (cur?.raw && cur !== prev && cur.fingerprint256 !== prev.fingerprint256 && out.length < 10) {
    const x = new X509Certificate(cur.raw);
    const name = cur.subject?.CN ?? cur.subject?.OU ?? cur.subject?.O ?? 'CA';
    out.push(caInfo(x, String(name)));
    if (anchors.has(spkiHash(x))) break;
    prev = cur;
    cur = cur.issuerCertificate;
  }
  return out;
}

/** True for a certificate that browsers reject ('incomplete' chains are usually completed by the browser). */
export const certRejected = (c) => (c.problem === undefined ? !c.trusted || !c.hostnameMatch : c.problem !== null && c.problem !== 'incomplete');

// ---------- Incomplete chain ----------

let rootCache;
const publicRoots = () =>
  (rootCache ??= tls.rootCertificates.flatMap((pem) => {
    try {
      return [new X509Certificate(pem)];
    } catch {
      return [];
    }
  }));
const issuedBy = (c, ca) => {
  try {
    return c.checkIssued(ca) && c.verify(ca.publicKey);
  } catch {
    return false;
  }
};
const inDate = (x, now = Date.now()) => Date.parse(x.validFrom) <= now && now <= Date.parse(x.validTo);

/** Downloads an intermediate from the address in the certificate (AIA). Plain http on port 80, public addresses, 64 KB, no redirects. */
async function fetchIssuer(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' || (u.port && u.port !== '80')) return null;
    const ip = await resolvePublic(u.hostname);
    const der = await new Promise((resolve, reject) => {
      const req = http.get({ host: ip, port: 80, path: u.pathname + u.search, headers: { Host: u.hostname }, agent: false, signal: AbortSignal.timeout(4000) }, (res) => {
        if (res.statusCode !== 200) return req.destroy(new Error(`HTTP ${res.statusCode}`));
        const parts = [];
        let size = 0;
        res.on('data', (d) => ((size += d.length) > 65536 ? req.destroy(new Error('too large')) : parts.push(d)));
        res.on('end', () => resolve(Buffer.concat(parts)));
        res.on('error', reject);
      });
      req.on('error', reject);
    });
    return new X509Certificate(der);
  } catch {
    return null;
  }
}

/**
 * Tries to complete the chain as Chrome does. Returns the CAs up to a public root, or null if it cannot get there.
 * @param {X509Certificate[]} sent certificates sent by the server, from the site upwards
 * @returns {Promise<import('../index').ChainCa[] | null>}
 */
export async function completeChain(sent, roots = publicRoots(), fetchCa = fetchIssuer) {
  const path = [...sent];
  const cn = (x) => x.subject?.match(/^CN=(.*)$/m)?.[1] ?? x.subject?.match(/^O=(.*)$/m)?.[1] ?? 'CA';
  for (let i = 0; i < 4; i++) {
    const last = path.at(-1);
    if (!path.every((x) => inDate(x))) return null;
    const root = roots.find((ca) => issuedBy(last, ca));
    if (root) return [...path.slice(1), root].map((x) => caInfo(x, cn(x)));
    const url = last.infoAccess?.match(/CA Issuers - URI:(http:[^\s"]+)/)?.[1];
    const next = url ? await fetchCa(url) : null;
    if (!next?.ca || !issuedBy(last, next)) return null;
    path.push(next);
  }
  return null;
}

/** Why a browser would not accept the certificate; null = valid. */
function certProblem(x, trusted, hostnameMatch) {
  if (!x) return 'untrusted';
  const now = Date.now();
  if (now > Date.parse(x.validTo)) return 'expired';
  if (now < Date.parse(x.validFrom)) return 'not-yet';
  if (!hostnameMatch) return 'name';
  if (trusted) return null;
  return x.issuer === x.subject ? 'self-signed' : 'untrusted';
}

/**
 * Is the site affected by the browser block on P-256 CAs?
 * If the server has both an RSA and an ECDSA certificate, `which` names the affected one.
 * @returns {{ ca: string|null, validAtCutoff: boolean, which: string|null } | null} null = cannot tell
 *   (untrusted or private chain: the block only covers public CAs)
 */
export function p256Status(cert) {
  const certs = cert ? [cert, ...(cert.others ?? [])].filter((c) => (c.trusted || c.problem === 'incomplete') && c.chain?.length) : [];
  if (!certs.length) return null;
  const late = (c) => !!c.validTo && Date.parse(c.validTo) >= Date.parse(P256_CA_CUTOFF);
  const p256Ca = (c) => c.chain.find((x) => x.curve === 'prime256v1');
  const hits = certs.filter(p256Ca);
  const hit = hits.find(late) ?? hits[0];
  if (!hit) return { ca: null, validAtCutoff: certs.some(late), which: null };
  return { ca: p256Ca(hit).name, validAtCutoff: late(hit), which: certs.length > 1 ? (hit.keyType === 'EC' ? 'ECDSA' : hit.keyType) : null };
}

// ---------- Certificate inspection (full handshake) ----------

/** Client options that make a server present only an RSA or only an ECDSA certificate. */
const ONLY_KEY = {
  EC: { sigalgs: 'ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512', auth: 'ECDHE+aECDSA' },
  RSA: { sigalgs: 'rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512', auth: 'ECDHE+aRSA:kRSA' },
};

/**
 * Like inspectCertificate(), but also looks for a second certificate of the other key
 * type (RSA or ECDSA) and returns it in `others`.
 * @returns {Promise<import('../index').CertInfo>}
 */
export async function inspectCertificates(ip, host, timeoutMs = 8000, port = 443) {
  const [any, ec, rsa] = await Promise.all([
    inspectCertificate(ip, host, timeoutMs, port).catch((e) => e),
    inspectCertificate(ip, host, timeoutMs, port, 'EC').catch(() => null),
    inspectCertificate(ip, host, timeoutMs, port, 'RSA').catch(() => null),
  ]);
  // If the normal connection drops but one of the other two works, use that one
  const main = any instanceof Error ? (ec ?? rsa) : any;
  if (!main) throw any;
  const others = [ec, rsa].filter((c, i) => c && c.keyType === ['EC', 'RSA'][i] && c.keyType !== main.keyType);
  return others.length ? { ...main, others } : main;
}

/**
 * @param {'EC'|'RSA'} [only] ask only for a certificate with this key type
 * @returns {Promise<import('../index').CertInfo>}
 */
export function inspectCertificate(ip, host, timeoutMs = 8000, port = 443, only) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({
      host: ip,
      port,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      ...(only && {
        sigalgs: ONLY_KEY[only].sigalgs,
        ciphers: `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:${ONLY_KEY[only].auth}`,
      }),
    });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('timeout'));
    }, timeoutMs);
    sock.once('secureConnect', () => {
      clearTimeout(timer);
      try {
        const peer = sock.getPeerCertificate(true);
        const x = peer?.raw ? new X509Certificate(peer.raw) : null;
        const pk = x?.publicKey;
        const details = pk?.asymmetricKeyDetails ?? {};
        const keyType = (pk?.asymmetricKeyType ?? 'unknown').toUpperCase();
        const eph = sock.getEphemeralKeyInfo();
        const validTo = peer?.valid_to ? new Date(peer.valid_to) : null;
        const hostnameMatch = peer?.raw ? tls.checkServerIdentity(host, peer) === undefined : false;
        const info = {
          protocol: sock.getProtocol(),
          cipher: sock.getCipher()?.standardName ?? sock.getCipher()?.name ?? null,
          keyExchange: eph?.name ?? eph?.type ?? null,
          keyType,
          keyBits: details.modulusLength ?? peer?.bits ?? null,
          curve: details.namedCurve ?? null,
          issuer: peer?.issuer?.O ?? peer?.issuer?.CN ?? null,
          validTo: validTo?.toISOString() ?? null,
          daysLeft: validTo ? Math.floor((validTo.getTime() - Date.now()) / 86400000) : null,
          trusted: sock.authorized,
          hostnameMatch,
          problem: certProblem(x, sock.authorized, hostnameMatch),
          chain: peer?.raw ? chainCas(peer) : [],
        };
        if (info.problem !== 'untrusted' || !x) return resolve(info);
        const sent = [x];
        for (let c = peer.issuerCertificate; c?.raw && !c.raw.equals(sent.at(-1).raw) && sent.length < 6; c = c.issuerCertificate) sent.push(new X509Certificate(c.raw));
        completeChain(sent).then(
          (chain) => resolve(chain ? { ...info, problem: 'incomplete', chain } : info),
          () => resolve(info),
        );
      } catch (e) {
        reject(e);
      } finally {
        sock.end();
      }
    });
    sock.once('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}
