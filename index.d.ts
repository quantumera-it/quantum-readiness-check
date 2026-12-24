export declare const GROUPS: {
  readonly X25519MLKEM768: 0x11ec;
  readonly SecP256r1MLKEM768: 0x11eb;
  readonly X25519Kyber768Draft00: 0x6399;
  readonly x25519: 0x001d;
};
export type GroupName = keyof typeof GROUPS;
export type ProbeResult = 'supported' | 'not_supported' | 'error';
export type Level = 'good' | 'warn' | 'bad';

export interface CertInfo {
  protocol: string | null;
  cipher: string | null;
  keyExchange: string | null;
  keyType: string;
  keyBits: number | null;
  curve: string | null;
  issuer: string | null;
  validTo: string | null;
  daysLeft: number | null;
  trusted: boolean;
  hostnameMatch: boolean;
  /** CAs above the site certificate, from the issuer up to the root. */
  chain: ChainCa[];
  /** Second certificate, when the server has both an RSA and an ECDSA one. */
  others?: CertInfo[];
}

export interface ChainCa {
  name: string;
  keyType: string;
  keyBits: number | null;
  curve: string | null;
}

export interface P256Status {
  /** First CA in the chain with an ECDSA P-256 key, or null if there is none. */
  ca: string | null;
  /** true if the site certificate is still valid when browsers start blocking P-256 CAs. */
  validAtCutoff: boolean;
  /** Key type of the affected certificate, only when the server uses two. */
  which: string | null;
}

export interface Provider {
  id: string;
  name: string;
  category: 'cloudflare' | 'cdn' | 'platform' | 'hosting' | 'nginx' | 'apache' | 'litespeed' | 'iis' | 'other-server' | 'unknown';
  via: 'header' | 'dns' | 'server' | 'none';
}

export interface Finding {
  id: string;
  level: Level;
  title: string;
  detail: string;
}

export interface Report {
  host: string;
  checkedAt: string;
  /** 0-100 */
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  /** true if X25519MLKEM768 or SecP256r1MLKEM768 is accepted */
  hybridPq: boolean;
  summary: string;
  pq: Record<GroupName, ProbeResult>;
  cert: CertInfo | null;
  findings: Finding[];
  provider?: Provider;
  /** Step-by-step upgrade guide for the detected provider (only when not post-quantum). */
  guide?: string;
}

export interface CheckOptions {
  /** Language of findings and summary. Default "en". */
  lang?: 'en' | 'it';
  /** Per-probe timeout in ms. Default 6000. */
  timeoutMs?: number;
  /** Allow IP literals, private addresses and ports other than 443. Default false (SSRF-safe). */
  allowPrivate?: boolean;
  /** Detect CDN / hosting / web server. Default true. */
  detectHosting?: boolean;
}

export declare class InputError extends Error {}

export declare function runCheck(input: string, opts?: CheckOptions): Promise<Report>;
export declare function parseTarget(input: string, opts?: { allowPrivate?: boolean }): { host: string; port: number };
export declare function normalizeHost(input: string): string;
export declare function isPublicIP(ip: string): boolean;
export declare function resolvePublic(host: string, opts?: { allowPrivate?: boolean }): Promise<string>;
export declare function buildClientHello(host: string, groups: number[]): Buffer;
export declare function parseServerResponse(buf: Buffer, group: number): ProbeResult | null;
export declare function probeGroup(ip: string, host: string, group: number, timeoutMs?: number, port?: number): Promise<ProbeResult>;
export declare function inspectCertificate(ip: string, host: string, timeoutMs?: number, port?: number, only?: 'EC' | 'RSA'): Promise<CertInfo>;
export declare function inspectCertificates(ip: string, host: string, timeoutMs?: number, port?: number): Promise<CertInfo>;
export declare const P256_CA_CUTOFF: string;
export declare function chainCas(leaf: import('node:tls').DetailedPeerCertificate, anchors?: Set<string>): ChainCa[];
/** null = cannot tell (untrusted or private chain). */
export declare function p256Status(cert: CertInfo | null): P256Status | null;
export declare function buildReport(host: string, pq: Record<GroupName, ProbeResult>, cert: CertInfo | null, opts?: { lang?: 'en' | 'it' }): Report;
export declare function detectProvider(ip: string, host: string, port?: number): Promise<Provider>;
export declare function fromHeaders(h: Record<string, string | string[] | undefined>): Provider | undefined;
export declare function fromNameservers(ns: string[]): Provider | undefined;
export declare function fromServer(server: string | undefined): Provider | undefined;
export declare function guideUrl(provider?: Provider): string;
