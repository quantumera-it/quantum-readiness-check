export declare const GROUPS: {
  readonly X25519MLKEM768: 0x11ec;
  readonly SecP256r1MLKEM768: 0x11eb;
  readonly SecP384r1MLKEM1024: 0x11ed;
  readonly X25519Kyber768Draft00: 0x6399;
  readonly x25519: 0x001d;
};
export type GroupName = keyof typeof GROUPS;
export type ProbeResult = 'supported' | 'not_supported' | 'error';
/** Highest obsolete TLS version accepted; false = refused, null = could not tell. */
export type OldTls = 'TLSv1.1' | 'TLSv1' | false | null;
/** 'incomplete' = missing intermediate, but the chain leads to a public root. */
export type CertProblem = 'expired' | 'not-yet' | 'name' | 'self-signed' | 'untrusted' | 'incomplete';
export type Status = 'pq' | 'pq-badcert' | 'pq-unused' | 'pq-partial' | 'classic' | 'classic-badcert' | 'unreachable' | 'kex-unknown' | 'cert-unknown';
export type FirstReply = { kind: 'hello'; version: number; hrr: boolean; group: number | null } | { kind: 'refused' | 'invalid' };

export interface Probes {
  pq: Partial<Record<GroupName, ProbeResult>>;
  /** Group the server picks with a current browser, 'refused' if it refuses TLS 1.3, null if not verified. */
  browser?: string | null;
  oldTls?: OldTls;
  /** Addresses behind the same name that answered, and how many of them give a current browser classical key exchange. */
  nodes?: { tested: number; classic: number };
}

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
  /** Why browsers would not accept it; null = valid. */
  problem?: CertProblem | null;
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
  /** 0-100 (0 when there is no grade) */
  score: number;
  /** '?' = the site could not be read or verified: not a fail */
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | '?';
  status: Status;
  /** true if any hybrid ML-KEM group is accepted */
  hybridPq: boolean;
  /** true if a current browser really gets post-quantum key exchange */
  browserPq: boolean;
  summary: string;
  pq: Partial<Record<GroupName, ProbeResult>>;
  browser: string | null;
  oldTls: OldTls;
  nodes?: { tested: number; classic: number };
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
export declare function buildClientHello(host: string, groups: number[], shares?: [group: number, key: Buffer][]): Buffer;
export declare function buildBrowserHello(host: string): Buffer;
export declare function buildOldTlsHello(host: string): Buffer;
export declare function parseFirstReply(buf: Buffer): FirstReply | null;
export declare function parseServerResponse(buf: Buffer, group: number): ProbeResult | null;
export declare function probeGroup(ip: string, host: string, group: number, timeoutMs?: number, port?: number): Promise<ProbeResult>;
export declare function probeBrowser(ip: string, host: string, timeoutMs?: number, port?: number): Promise<string | null>;
export declare function probeOldTls(ip: string, host: string, timeoutMs?: number, port?: number): Promise<OldTls>;
export declare function resolvePublicAll(host: string, opts?: { allowPrivate?: boolean }): Promise<string[]>;
/** probeServer() on the first address, then the deciding checks on the others (up to 5 more). */
export declare function probeSite(ips: string[], host: string, port?: number, timeoutMs?: number): Promise<Probes & { cert: CertInfo | null }>;
export declare function probeServer(ip: string, host: string, port?: number, timeoutMs?: number): Promise<Probes & { cert: CertInfo | null }>;
export declare function certRejected(cert: CertInfo): boolean;
/** CAs up to a public root after downloading the missing intermediates, or null. */
export declare function completeChain(sent: import('node:crypto').X509Certificate[], roots?: import('node:crypto').X509Certificate[], fetchCa?: (url: string) => Promise<import('node:crypto').X509Certificate | null>): Promise<ChainCa[] | null>;
export declare function inspectCertificate(ip: string, host: string, timeoutMs?: number, port?: number, only?: 'EC' | 'RSA'): Promise<CertInfo>;
export declare function inspectCertificates(ip: string, host: string, timeoutMs?: number, port?: number): Promise<CertInfo>;
export declare const P256_CA_CUTOFF: string;
export declare function chainCas(leaf: import('node:tls').DetailedPeerCertificate, anchors?: Set<string>): ChainCa[];
/** null = cannot tell (untrusted or private chain). */
export declare function p256Status(cert: CertInfo | null): P256Status | null;
export declare function buildReport(host: string, probes: Probes | Probes['pq'], cert: CertInfo | null, opts?: { lang?: 'en' | 'it' }): Report;
export declare function detectProvider(ip: string, host: string, port?: number): Promise<Provider>;
export declare function fromHeaders(h: Record<string, string | string[] | undefined>): Provider | undefined;
export declare function fromNameservers(ns: string[]): Provider | undefined;
export declare function fromServer(server: string | undefined): Provider | undefined;
export declare function guideUrl(provider?: Provider): string;
