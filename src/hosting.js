/**
 * Best-effort detection of where a site runs (CDN, platform, shared hosting or
 * web server software), so the report can point to the right upgrade guide.
 *
 * Sources, in priority order:
 *  1. HTTP headers of a HEAD request to the already-validated IP (CDNs, platforms);
 *  2. the domain's nameservers (shared hosting providers);
 *  3. the Server header (nginx, Apache, LiteSpeed, IIS, Caddy).
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import https from 'node:https';
import dns from 'node:dns/promises';

/** Section of https://quantumera.it/diventa-quantum-safe/ for each category. */
const GUIDE_ANCHORS = {
  cloudflare: 'cloudflare',
  cdn: 'cdn',
  platform: 'piattaforme',
  hosting: 'hosting',
  nginx: 'nginx',
  apache: 'apache',
  litespeed: 'litespeed',
  iis: 'iis',
  'other-server': 'altri-server',
  unknown: 'non-rilevato',
};

/** Step-by-step guide (Italian) to enable hybrid post-quantum TLS for this provider. */
export const guideUrl = (provider) =>
  `https://quantumera.it/diventa-quantum-safe/#${GUIDE_ANCHORS[provider?.category] ?? 'non-rilevato'}`;

const P = (id, name, category, via) => ({ id, name, category, via });

/** @param {Record<string, string|string[]|undefined>} h lower-cased header map */
export function fromHeaders(h) {
  const get = (k) => {
    const v = h[k];
    return (Array.isArray(v) ? v.join(',') : v ?? '').toLowerCase();
  };
  const server = get('server');
  const via = get('via');
  if (h['cf-ray'] || server.includes('cloudflare')) return P('cloudflare', 'Cloudflare', 'cloudflare', 'header');
  if (h['x-amz-cf-id'] || via.includes('cloudfront')) return P('cloudfront', 'Amazon CloudFront', 'cdn', 'header');
  if (server.includes('akamai') || Object.keys(h).some((k) => k.startsWith('x-akamai'))) return P('akamai', 'Akamai', 'cdn', 'header');
  if (h['x-fastly-request-id'] || (get('x-served-by').includes('cache-') && via.includes('varnish'))) return P('fastly', 'Fastly', 'cdn', 'header');
  if (h['x-azure-ref']) return P('azure', 'Microsoft Azure (Front Door / App Service)', 'cdn', 'header');
  if (server === 'google frontend' || server.startsWith('gws') || via.includes('google')) return P('google', 'Google Cloud', 'cdn', 'header');
  if (h['x-vercel-id'] || server === 'vercel') return P('vercel', 'Vercel', 'platform', 'header');
  if (h['x-nf-request-id'] || server === 'netlify') return P('netlify', 'Netlify', 'platform', 'header');
  if (server === 'github.com') return P('github-pages', 'GitHub Pages', 'platform', 'header');
  if (h['x-wix-request-id'] || server.includes('pepyaka')) return P('wix', 'Wix', 'platform', 'header');
  if (h['x-shopid'] || h['x-shopify-stage'] || get('powered-by').includes('shopify')) return P('shopify', 'Shopify', 'platform', 'header');
  if (server.includes('squarespace')) return P('squarespace', 'Squarespace', 'platform', 'header');
  return undefined;
}

const NS_RULES = [
  [/siteground\.net$/, 'siteground', 'SiteGround'],
  [/(technorail\.com|aruba\.it|arubadns\.\w+)$/, 'aruba', 'Aruba'],
  [/register\.it$/, 'register', 'Register.it'],
  [/(ovh\.net|ovh\.ca|anycast\.me)$/, 'ovh', 'OVHcloud'],
  [/(ui-dns\.\w+|ionos\.\w+)$/, 'ionos', 'IONOS'],
  [/(dns-parking\.com|hostinger\.\w+)$/, 'hostinger', 'Hostinger'],
  [/netsons\.\w+$/, 'netsons', 'Netsons'],
  [/serverplan\.\w+$/, 'serverplan', 'Serverplan'],
  [/keliweb\.\w+$/, 'keliweb', 'Keliweb'],
  [/(domaincontrol\.com)$/, 'godaddy', 'GoDaddy'],
];

/** @param {string[]} ns */
export function fromNameservers(ns) {
  for (const n of ns.map((x) => x.toLowerCase().replace(/\.$/, ''))) {
    for (const [re, id, name] of NS_RULES) if (re.test(n)) return P(id, name, 'hosting', 'dns');
  }
  return undefined;
}

/** @param {string|undefined} server */
export function fromServer(server) {
  const s = (server ?? '').toLowerCase();
  if (!s) return undefined;
  if (s.includes('openresty') || s.startsWith('nginx')) return P('nginx', 'Nginx', 'nginx', 'server');
  if (s.startsWith('apache')) return P('apache', 'Apache', 'apache', 'server');
  if (s.includes('litespeed')) return P('litespeed', 'LiteSpeed', 'litespeed', 'server');
  if (s.includes('microsoft-iis')) return P('iis', 'Microsoft IIS (Windows)', 'iis', 'server');
  if (s.includes('caddy')) return P('caddy', 'Caddy', 'other-server', 'server');
  return undefined;
}

const USER_AGENT = 'QuantumReadinessCheck/1.0 (+https://github.com/quantumera-it/quantum-readiness-check)';

function head(ip, host, port = 443, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const req = https.request(
      { host: ip, servername: host, port, method: 'HEAD', path: '/', headers: { Host: host, 'User-Agent': USER_AGENT }, rejectUnauthorized: false, timeout: timeoutMs },
      (res) => {
        res.resume();
        resolve(res.headers);
      },
    );
    req.on('timeout', () => req.destroy());
    req.on('error', () => resolve({}));
    req.end();
  });
}

async function nameservers(host) {
  // Walk up from the subdomain to the registered domain (www.example.it -> example.it).
  const labels = host.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    try {
      const ns = await dns.resolveNs(labels.slice(i).join('.'));
      if (ns.length) return ns;
    } catch {}
  }
  return [];
}

/**
 * @returns {Promise<import('../index').Provider>}
 */
export async function detectProvider(ip, host, port = 443) {
  const [h, ns] = await Promise.all([head(ip, host, port), nameservers(host).catch(() => [])]);
  const srv = Array.isArray(h.server) ? h.server[0] : h.server;
  return fromHeaders(h) ?? fromNameservers(ns) ?? fromServer(srv) ?? P('unknown', 'unknown', 'unknown', 'none');
}
