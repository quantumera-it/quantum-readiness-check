/**
 * Scoring: turns raw probe results into a grade (A-F) and human-readable findings.
 *
 * Weights (max 100):
 *   55  hybrid post-quantum key exchange (X25519MLKEM768 or SecP256r1MLKEM768)
 *       (30 if only the obsolete X25519Kyber768Draft00)
 *   15  TLS 1.3
 *   10-15 certificate key (classical; stronger keys get 15)
 *   10  trusted chain matching the hostname
 *    5  certificate not about to expire (>= 15 days)
 * A P-256 CA in the chain is reported as a finding but does not change the grade,
 * which measures post-quantum readiness.
 * Grades: A >= 85, B >= 70, C >= 50, D >= 30, F < 30.
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import { p256Status } from './tls-probe.js';

const T = {
  en: {
    unreachable: ['HTTPS server unreachable', 'Could not complete a TLS handshake.'],
    unreachableSummary: 'The server could not be analysed.',
    kexPq: (g) => ['Hybrid post-quantum key exchange enabled', `The server accepts ${g} (ML-KEM, FIPS 203). Traffic with modern browsers is protected against "harvest now, decrypt later".`],
    kexDraft: ['Only the draft version (Kyber draft)', 'The server supports X25519Kyber768Draft00, which has been replaced by the X25519MLKEM768 standard. Current browsers no longer offer it: update your TLS library.'],
    kexClassic: (k) => ['Classical key exchange only (exposed to "harvest now, decrypt later")', `The server does not accept X25519MLKEM768. Sessions use ${k ?? 'classical ECDHE'}: anyone recording traffic today could decrypt it with a cryptographically relevant quantum computer.`],
    tls13: ['TLS 1.3 supported', 'TLS 1.3 is a prerequisite for post-quantum key exchange.'],
    noTls13: (p) => ['TLS 1.3 not supported', `The server negotiates ${p ?? 'an obsolete version'}. Without TLS 1.3, post-quantum key exchange cannot be enabled.`],
    cert: (d) => [`Certificate with ${d} key (not quantum-safe)`, 'All public Web certificates use RSA or ECDSA today: this is expected. The risk is future forgery, not data already exchanged. Per NIST IR 8547 these algorithms are deprecated after 2030 and disallowed after 2035: make sure your certificate provider has an ML-DSA roadmap.'],
    certP256: (ca, late, which) => [`Certificate chain with a P-256 CA (${ca})`, `From 15 March 2027 Chrome, Edge and Firefox no longer accept certificates that depend on an authority with an ECDSA P-256 key: visitors will see a full-page warning. Google has said the date may be brought forward. ${late ? 'This certificate will still be valid on that day: have it reissued before then.' : 'This certificate expires earlier: when it renews, check that the new chain contains no P-256 CA.'}${which ? ` The server uses two certificates: the ${which} one is affected.` : ''}`],
    certP256Ok: ['No P-256 CA in the certificate chain', 'The Chrome, Edge and Firefox block on CAs with an ECDSA P-256 key (15 March 2027) does not affect this certificate.'],
    certTrust: ['Invalid or untrusted certificate', 'The certificate chain cannot be verified or does not match the domain.'],
    certExp: (n) => [`Certificate expires in ${n} days`, 'Automate renewal (ACME): crypto-agility starts here.'],
    summaryPq: 'Good starting point: the connection is already protected with hybrid post-quantum cryptography. Certificates and internal systems still need a plan.',
    summaryClassic: 'The site still uses only classical cryptography (RSA/ECC). Data in transit is exposed to "harvest now, decrypt later".',
  },
  it: {
    unreachable: ['Server HTTPS non raggiungibile', 'Non siamo riusciti a completare un handshake TLS.'],
    unreachableSummary: 'Impossibile analizzare il server.',
    kexPq: (g) => ['Scambio chiavi post-quantum ibrido attivo', `Il server accetta ${g} (ML-KEM, FIPS 203). Il traffico scambiato con browser moderni è protetto contro "Harvest Now, Decrypt Later".`],
    kexDraft: ['Solo la versione bozza (Kyber draft)', 'Il server supporta X25519Kyber768Draft00, ormai sostituito dallo standard X25519MLKEM768. I browser attuali non lo offrono più: aggiorna la libreria TLS.'],
    kexClassic: (k) => ['Scambio chiavi solo classico (vulnerabile a "Harvest Now, Decrypt Later")', `Il server non accetta X25519MLKEM768. Le sessioni usano ${k ?? 'ECDHE classico'}: chi registra oggi il traffico potrà decifrarlo con un computer quantistico crittograficamente rilevante.`],
    tls13: ['TLS 1.3 supportato', 'TLS 1.3 è il prerequisito per lo scambio chiavi post-quantum.'],
    noTls13: (p) => ['TLS 1.3 non supportato', `Il server negozia ${p ?? 'una versione obsoleta'}. Senza TLS 1.3 non è possibile attivare lo scambio chiavi post-quantum.`],
    cert: (d) => [`Certificato con chiave ${d} (non quantum-safe)`, 'Tutti i certificati Web pubblici oggi usano RSA o ECDSA: è normale. Il rischio riguarda falsificazioni future, non i dati già scambiati. Secondo NIST IR 8547 questi algoritmi saranno deprecati dopo il 2030 e vietati dopo il 2035: assicurati che il tuo fornitore di certificati abbia una roadmap ML-DSA.'],
    certP256: (ca, late, which) => [`Catena del certificato con una CA P-256 (${ca})`, `Dal 15 marzo 2027 Chrome, Edge e Firefox non accettano più i certificati che dipendono da un'autorità con chiave ECDSA P-256: i visitatori vedranno un avviso a tutta pagina. Google ha scritto che la data può essere anticipata. ${late ? 'Questo certificato sarà ancora valido quel giorno: va fatto riemettere prima.' : 'Questo certificato scade prima: al rinnovo controlla che la nuova catena non contenga CA P-256.'}${which ? ` Il server usa due certificati: è coinvolto quello ${which}.` : ''}`],
    certP256Ok: ['Nessuna CA P-256 nella catena del certificato', 'Lo stop di Chrome, Edge e Firefox alle CA con chiave ECDSA P-256 (15 marzo 2027) non riguarda questo certificato.'],
    certTrust: ['Certificato non valido o non attendibile', 'La catena di certificazione non è verificabile o non corrisponde al dominio.'],
    certExp: (n) => [`Il certificato scade tra ${n} giorni`, "Automatizza il rinnovo (ACME): l'agilità crittografica parte da qui."],
    summaryPq: 'Ottimo punto di partenza: la connessione è già protetta con crittografia post-quantum ibrida. Restano da pianificare certificati e sistemi interni.',
    summaryClassic: 'Il sito usa ancora solo crittografia tradizionale (RSA/ECC). I dati in transito sono esposti al rischio "Harvest Now, Decrypt Later".',
  },
};

const finding = (id, level, [title, detail]) => ({ id, level, title, detail });

/**
 * @param {string} host
 * @param {Record<string, 'supported'|'not_supported'|'error'>} pq probe results by group name
 * @param {import('../index').CertInfo|null} cert
 * @param {{ lang?: 'en'|'it' }} [opts]
 * @returns {import('../index').Report}
 */
export function buildReport(host, pq, cert, opts = {}) {
  const t = T[opts.lang] ?? T.en;
  const findings = [];
  let score = 0;
  const tls13 = pq.x25519 === 'supported' || cert?.protocol === 'TLSv1.3';
  const hybrid = pq.X25519MLKEM768 === 'supported' || pq.SecP256r1MLKEM768 === 'supported';
  const checkedAt = new Date().toISOString();

  if (!cert && !tls13) {
    findings.push(finding('unreachable', 'bad', t.unreachable));
    return { host, checkedAt, score: 0, grade: 'F', hybridPq: false, summary: t.unreachableSummary, pq, cert, findings };
  }

  // 1. Key exchange: protects against "harvest now, decrypt later"
  if (hybrid) {
    score += 55;
    findings.push(finding('kex-pq', 'good', t.kexPq(pq.X25519MLKEM768 === 'supported' ? 'X25519MLKEM768' : 'SecP256r1MLKEM768')));
  } else if (pq.X25519Kyber768Draft00 === 'supported') {
    score += 30;
    findings.push(finding('kex-draft', 'warn', t.kexDraft));
  } else {
    findings.push(finding('kex-classic', 'bad', t.kexClassic(cert?.keyExchange)));
  }

  // 2. TLS 1.3
  if (tls13) {
    score += 15;
    findings.push(finding('tls13', 'good', t.tls13));
  } else {
    findings.push(finding('tls13', 'bad', t.noTls13(cert?.protocol)));
  }

  // 3. Certificate (signature): no public CA issues PQC Web certificates yet
  if (cert) {
    const k = cert.keyType;
    const desc = (k === 'RSA' ? `RSA ${cert.keyBits ?? ''} bit` : k === 'EC' ? `ECDSA ${cert.curve ?? ''}` : k).trim();
    const strongClassic = (k === 'RSA' && (cert.keyBits ?? 0) >= 3072) || (k === 'EC' && cert.curve !== 'prime256v1') || k === 'ED25519';
    score += k === 'EC' || strongClassic ? 15 : 10;
    findings.push(finding('cert', 'warn', t.cert(desc)));
    const p256 = p256Status(cert);
    if (p256?.ca) findings.push(finding('cert-p256', p256.validAtCutoff ? 'bad' : 'warn', t.certP256(p256.ca, p256.validAtCutoff, p256.which)));
    else if (p256) findings.push(finding('cert-p256', 'good', t.certP256Ok));
    if (!cert.trusted || !cert.hostnameMatch) findings.push(finding('cert-trust', 'bad', t.certTrust));
    else score += 10;
    if (cert.daysLeft !== null && cert.daysLeft < 15) findings.push(finding('cert-exp', 'warn', t.certExp(cert.daysLeft)));
    else score += 5;
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';
  return { host, checkedAt, score, grade, hybridPq: hybrid, summary: hybrid ? t.summaryPq : t.summaryClassic, pq, cert, findings };
}
