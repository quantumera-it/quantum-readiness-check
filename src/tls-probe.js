/**
 * TLS probes used by the Quantum Readiness Check.
 *
 * 1. probeGroup(): sends a raw TLS 1.3 ClientHello that offers ONE key-exchange
 *    group and an EMPTY key_share. A server that supports the group answers with a
 *    HelloRetryRequest selecting it; otherwise it closes with an alert or picks
 *    something else. This works regardless of the OpenSSL version on the client.
 * 2. inspectCertificate(): a normal handshake with Node's tls module, to read the
 *    certificate (key type and size), negotiated TLS version and cipher.
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';

/** TLS NamedGroup code points (IANA). */
export const GROUPS = Object.freeze({
  X25519MLKEM768: 0x11ec,
  SecP256r1MLKEM768: 0x11eb,
  X25519Kyber768Draft00: 0x6399,
  x25519: 0x001d,
});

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
export async function resolvePublic(host, opts = {}) {
  if (net.isIP(host)) {
    if (!opts.allowPrivate && !isPublicIP(host)) throw new InputError('The domain points to a non-public address.');
    return host;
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
  return (addrs.find((a) => a.family === 4) ?? addrs[0]).address;
}

// ---------- Minimal TLS 1.3 ClientHello ----------

const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u24 = (n) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
const vec16 = (b) => Buffer.concat([u16(b.length), b]);
const ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);

/**
 * Builds a TLS 1.3-only ClientHello offering `groups` with an empty key_share,
 * which forces a HelloRetryRequest from servers that support one of them.
 * @param {string} host SNI
 * @param {number[]} groups
 */
export function buildClientHello(host, groups) {
  const exts = [];
  if (!net.isIP(host)) {
    const sni = Buffer.from(host, 'ascii');
    exts.push(ext(0x0000, vec16(Buffer.concat([Buffer.from([0]), vec16(sni)])))); // server_name
  }
  exts.push(
    ext(0x000a, vec16(Buffer.concat(groups.map(u16)))), // supported_groups
    ext(0x000d, vec16(Buffer.concat([0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807].map(u16)))), // signature_algorithms
    ext(0x0010, vec16(Buffer.concat([Buffer.from([2]), Buffer.from('h2'), Buffer.from([8]), Buffer.from('http/1.1')]))), // ALPN
    ext(0x002b, Buffer.from([2, 0x03, 0x04])), // supported_versions: TLS 1.3 only
    ext(0x002d, Buffer.from([1, 1])), // psk_key_exchange_modes: psk_dhe_ke
    ext(0x0033, vec16(Buffer.alloc(0))), // empty key_share -> forces HelloRetryRequest
  );
  const body = Buffer.concat([
    u16(0x0303), // legacy_version
    randomBytes(32),
    Buffer.from([32]),
    randomBytes(32), // legacy_session_id
    vec16(Buffer.concat([0x1301, 0x1302, 0x1303].map(u16))),
    Buffer.from([1, 0]), // compression: null
    vec16(Buffer.concat(exts)),
  ]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(hs.length), hs]);
}

/**
 * Parses the server's first flight.
 * @returns {'supported'|'not_supported'|'error'|null} null = need more bytes
 */
export function parseServerResponse(buf, group) {
  if (buf.length < 5) return null;
  const type = buf[0];
  const len = buf.readUInt16BE(3);
  if (type === 0x15) return 'not_supported'; // alert (e.g. handshake_failure)
  if (type !== 0x16) return 'error';
  if (buf.length < 5 + 4) return null;
  const hsType = buf[5];
  const hsLen = buf.readUIntBE(6, 3);
  if (hsType !== 2) return 'error';
  if (buf.length < 9 + Math.min(hsLen, len - 4)) return null;
  const sh = buf.subarray(9, 9 + hsLen);
  let p = 2;
  const random = sh.subarray(p, p + 32);
  p += 32;
  const sidLen = sh[p];
  p += 1 + sidLen + 2 + 1; // session id, cipher suite, compression
  if (p + 2 > sh.length) return 'error';
  const extEnd = p + 2 + sh.readUInt16BE(p);
  p += 2;
  let selected = null;
  while (p + 4 <= extEnd && p + 4 <= sh.length) {
    const t = sh.readUInt16BE(p);
    const l = sh.readUInt16BE(p + 2);
    if (t === 0x0033 && l >= 2) selected = sh.readUInt16BE(p + 4);
    p += 4 + l;
  }
  const isHRR = random.equals(HRR_RANDOM);
  if (selected === group) return 'supported';
  return isHRR || selected !== null ? 'not_supported' : 'error';
}

/**
 * Asks the server whether it accepts a single key-exchange group.
 * @param {string} ip address to connect to
 * @param {string} host SNI
 * @param {number} group NamedGroup code point (see GROUPS)
 * @returns {Promise<'supported'|'not_supported'|'error'>}
 */
export function probeGroup(ip, host, group, timeoutMs = 6000, port = 443) {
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
    const timer = setTimeout(() => finish('error'), timeoutMs);
    sock.on('connect', () => sock.write(buildClientHello(host, [group])));
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const r = parseServerResponse(buf, group);
      if (r) finish(r);
    });
    sock.on('end', () => finish(buf.length ? parseServerResponse(buf, group) ?? 'error' : 'not_supported'));
    sock.on('error', () => finish('error'));
  });
}

// ---------- Certificate chain: P-256 CAs ----------

/** From this moment Chrome, Edge and Firefox reject public chains that contain an ECDSA P-256 CA key. */
export const P256_CA_CUTOFF = '2027-03-15T00:00:00Z';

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
    const d = x.publicKey.asymmetricKeyDetails ?? {};
    const name = cur.subject?.CN ?? cur.subject?.OU ?? cur.subject?.O ?? 'CA';
    out.push({
      name: String(name).slice(0, 100),
      keyType: (x.publicKey.asymmetricKeyType ?? 'unknown').toUpperCase(),
      keyBits: d.modulusLength ?? null,
      curve: d.namedCurve ?? null,
    });
    if (anchors.has(spkiHash(x))) break;
    prev = cur;
    cur = cur.issuerCertificate;
  }
  return out;
}

/**
 * Is the site affected by the browser block on P-256 CAs?
 * If the server has both an RSA and an ECDSA certificate, `which` names the affected one.
 * @returns {{ ca: string|null, validAtCutoff: boolean, which: string|null } | null} null = cannot tell
 *   (untrusted or private chain: the block only covers public CAs)
 */
export function p256Status(cert) {
  const certs = cert ? [cert, ...(cert.others ?? [])].filter((c) => c.trusted && c.chain?.length) : [];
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
  const [main, ec, rsa] = await Promise.all([
    inspectCertificate(ip, host, timeoutMs, port),
    inspectCertificate(ip, host, timeoutMs, port, 'EC').catch(() => null),
    inspectCertificate(ip, host, timeoutMs, port, 'RSA').catch(() => null),
  ]);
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
        resolve({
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
          hostnameMatch: peer?.raw ? tls.checkServerIdentity(host, peer) === undefined : false,
          chain: peer?.raw ? chainCas(peer) : [],
        });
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
