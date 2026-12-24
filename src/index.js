/**
 * quantum-readiness-check
 * Checks whether a website's TLS endpoint is ready for the post-quantum era.
 * The engine behind https://quantumera.it (free online version, Italian).
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import { GROUPS, parseTarget, resolvePublic, probeGroup, inspectCertificates } from './tls-probe.js';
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
  const ip = await resolvePublic(host, opts);
  const timeoutMs = opts.timeoutMs ?? 6000;
  const names = Object.keys(GROUPS);
  const [probes, cert, provider] = await Promise.all([
    Promise.all(names.map((n) => probeGroup(ip, host, GROUPS[n], timeoutMs, port))),
    inspectCertificates(ip, host, timeoutMs + 2000, port).catch(() => null),
    opts.detectHosting === false ? undefined : detectProvider(ip, host, port).catch(() => undefined),
  ]);
  const pq = Object.fromEntries(names.map((n, i) => [n, probes[i]]));
  const report = buildReport(host, pq, cert, opts);
  if (provider) {
    report.provider = provider;
    if (!report.hybridPq) report.guide = guideUrl(provider);
  }
  return report;
}
