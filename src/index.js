/**
 * quantum-readiness-check
 * Checks whether a website's TLS endpoint is ready for the post-quantum era.
 * The engine behind https://quantumera.it (free online version, Italian).
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import { parseTarget, resolvePublic, probeServer } from './tls-probe.js';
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
  const [{ cert, ...probes }, provider] = await Promise.all([
    probeServer(ip, host, port, timeoutMs),
    opts.detectHosting === false ? undefined : detectProvider(ip, host, port).catch(() => undefined),
  ]);
  const report = buildReport(host, probes, cert, opts);
  if (provider) {
    report.provider = provider;
    if (report.grade !== '?' && !report.browserPq) report.guide = guideUrl(provider);
  }
  return report;
}
