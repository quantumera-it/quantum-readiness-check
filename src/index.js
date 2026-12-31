/**
 * quantum-readiness-check
 * Checks whether a website's TLS endpoint is ready for the post-quantum era.
 * The engine behind https://quantumera.it (free online version, Italian).
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import net from 'node:net';
import { InputError, parseTarget, probeSite, resolvePublicAll } from './tls-probe.js';
import { detectProvider, guideUrl } from './hosting.js';
import { buildReport } from './report.js';

export * from './tls-probe.js';
export { detectProvider, fromHeaders, fromNameservers, fromServer, guideUrl } from './hosting.js';
export { buildReport } from './report.js';

/**
 * Runs the full check on a domain.
 * @param {string} input domain or URL, e.g. "example.com" or "https://www.example.com/"
 * @param {import('../index').CheckOptions} [opts]
 * @returns {Promise<import('../index').Report>}
 */
export async function runCheck(input, opts = {}) {
  const { host, port } = parseTarget(input, opts);
  let failed;
  const first = await checkHost(host, port, opts).catch((e) => {
    if (!(e instanceof InputError)) throw e;
    failed = e;
    return null;
  });
  if (first && first.status !== 'unreachable') return first;
  // The name without www. often does not exist or does not answer: then the one with www. is tested, and report.host says so
  if (!host.startsWith('www.') && !net.isIP(host)) {
    const www = await checkHost(`www.${host}`, port, opts).catch(() => null);
    if (www && www.grade !== '?') return www;
  }
  if (!first) throw failed;
  return first;
}

async function checkHost(host, port, opts) {
  const ips = await resolvePublicAll(host, opts);
  const timeoutMs = opts.timeoutMs ?? 6000;
  const [{ cert, ...probes }, provider] = await Promise.all([
    probeSite(ips, host, port, timeoutMs),
    opts.detectHosting === false ? undefined : detectProvider(ips[0], host, port).catch(() => undefined),
  ]);
  const report = buildReport(host, probes, cert, opts);
  if (provider) {
    report.provider = provider;
    if (report.grade !== '?' && !report.browserPq) report.guide = guideUrl(provider);
  }
  return report;
}
