/**
 * Scoring: turns raw probe results into a grade (A-F) and human-readable findings.
 *
 * Weights (max 100):
 *   55  post-quantum key exchange as a current browser gets it: the server picks X25519MLKEM768
 *       (20 if a hybrid group is accepted but browsers still get classical key exchange;
 *        0 for the obsolete X25519Kyber768Draft00)
 *       (also 20 if the name has several addresses and at least one still gets classical key exchange)
 *   15  TLS 1.3
 *   10-15 certificate key (classical; stronger keys get 15)
 *   10  valid certificate for the hostname, with a complete chain
 *    5  certificate not about to expire (>= 15 days)
 * An incomplete chain caps the grade at B. An invalid certificate (expired, wrong name, self-signed, unknown CA) caps the grade at D.
 * No grade ('?') when the site cannot be read, or when a check that decides the grade got no answer twice.
 * A P-256 CA in the chain and TLS 1.0/1.1 are reported as findings but do not change the grade.
 * Grades: A >= 85, B >= 70, C >= 50, D >= 30, F < 30.
 *
 * Copyright (c) 2026 Quantumera (https://quantumera.it). MIT License.
 */
import { certRejected, p256Status } from './tls-probe.js';

const T = {
  en: {
    kexClassic: (k) => ['Classical key exchange only (exposed to "harvest now, decrypt later")', `The server does not accept X25519MLKEM768. Sessions use ${k ?? 'classical ECDHE'}: anyone recording traffic today could decrypt it with a cryptographically relevant quantum computer.`],
    tls13: ['TLS 1.3 supported', 'TLS 1.3 is a prerequisite for post-quantum key exchange.'],
    noTls13: (p) => ['TLS 1.3 not supported', `The server negotiates ${p ?? 'an obsolete version'}. Without TLS 1.3, post-quantum key exchange cannot be enabled.`],
    cert: (d) => [`Certificate with ${d} key (not quantum-safe)`, 'All public Web certificates use RSA or ECDSA today: this is expected. The risk is future forgery, not data already exchanged. Under NIST’s timeline of 30 December 2026, elliptic curves below 384 bits (such as P-256) are disallowed after 2027, RSA and larger curves are deprecated after 2028, and a general ban is planned after 2032: make sure your certificate provider has an ML-DSA roadmap.'],
    certP256: (ca, late, which) => [`Certificate chain with a P-256 CA (${ca})`, `From 15 March 2027 Chrome, Edge and Firefox no longer accept certificates that depend on an authority with an ECDSA P-256 key: visitors will see a full-page warning. Google has said the date may be brought forward. ${late ? 'This certificate will still be valid on that day: have it reissued before then.' : 'This certificate expires earlier: when it renews, check that the new chain contains no P-256 CA.'}${which ? ` The server uses two certificates: the ${which} one is affected.` : ''}`],
    certP256Ok: ['No P-256 CA in the certificate chain', 'The Chrome, Edge and Firefox block on CAs with an ECDSA P-256 key (15 March 2027) does not affect this certificate.'],
    unreachable: ['Website not analysed', 'Could not complete an HTTPS connection. This is not a fail: the website may be down, have no HTTPS or block automated checks.'],
    kexUnknown: ['Post-quantum key exchange not verified', 'The server responds, but not to the X25519MLKEM768 test. A firewall may be blocking larger TLS messages, or the server may be slow.'],
    kexSilent: ['Post-quantum key exchange not verified', 'The server knows post-quantum, but did not respond to the test made as a current browser. A firewall may be blocking larger TLS messages, or the server may be slow.'],
    kexPartial: (n) => ['Post-quantum enabled on only some of the servers', `${n.tested} addresses of the same website tested: ${n.classic} still ${n.classic === 1 ? 'uses' : 'use'} classical key exchange with current browsers. A visitor can land on any of them: the configuration must be the same on all.`],
    certUnknown: ['Certificate not read', 'The server responds, but the connection to read the certificate could not be completed.'],
    kexPq: ['Hybrid post-quantum key exchange enabled', 'The server uses X25519MLKEM768 (ML-KEM, FIPS 203) with current browsers. Traffic is protected against "harvest now, decrypt later".'],
    kexNotPreferred: (b) => ['Post-quantum available, but browsers do not use it', `The server accepts X25519MLKEM768, but with a current browser it picks ${b}, the classical method. Putting X25519MLKEM768 first in the configuration is usually enough.`],
    kexNotOffered: (g) => ['Post-quantum available, but browsers do not use it', `The server accepts ${g.join(' and ')}, which current browsers do not offer. Add X25519MLKEM768 in first place.`],
    kexDraft: ['Only the draft version (Kyber draft)', 'The server supports X25519Kyber768Draft00, which has been replaced by the X25519MLKEM768 standard. Current browsers no longer offer it and fall back to classical key exchange: update your TLS library.'],
    tlsOld: (v) => ['Obsolete TLS versions still enabled', `The server still accepts ${v}. TLS 1.0 and 1.1 are deprecated (RFC 8996): turn them off unless very old devices need them. This does not affect the grade.`],
    certTrust: (p) => ['Invalid certificate: browsers show a warning', `${{ expired: 'The certificate has expired.', 'not-yet': 'The certificate is not valid yet.', name: 'The certificate was issued to another name.', 'self-signed': 'The certificate is self-signed.' }[p] ?? 'The certificate does not lead back to a trusted authority.'} Until it is fixed the grade cannot exceed D.`],
    certChain: ['Incomplete certificate chain', 'The certificate is valid, but the server does not send the intermediate one. Many browsers fetch it on their own, other programs may refuse the connection. Until it is completed the grade cannot exceed B.'],
    certExp: (n) => [n < 1 ? 'Certificate expires within 24 hours' : `Certificate expires in ${n} ${n === 1 ? 'day' : 'days'}`, 'Automate renewal (ACME): crypto-agility starts here.'],
    summary: {
      pq: 'Good starting point: the connection is already protected with hybrid post-quantum cryptography. Certificates and internal systems still need a plan.',
      'pq-badcert': 'The key exchange is already post-quantum, but the certificate is invalid and browsers show a security warning. That is why the grade cannot exceed D.',
      'pq-unused': 'The server accepts post-quantum cryptography, but current browsers still get the classical kind. Data in transit remains exposed to "harvest now, decrypt later".',
      'pq-partial': 'The site answers from several servers and not all of them use post-quantum cryptography. Some visitors remain exposed to "harvest now, decrypt later".',
      classic: 'The site still uses only classical cryptography (RSA/ECC). Data in transit is exposed to "harvest now, decrypt later".',
      'classic-badcert': 'The site still uses only classical cryptography (RSA/ECC) and its certificate is invalid: browsers show a security warning.',
      unreachable: 'The site could not be read, so there is no grade. It may be down, have no HTTPS or block the check.',
      'kex-unknown': 'The server did not answer the post-quantum test, not even at the second attempt, so there is no grade. Try again in a few minutes.',
      'cert-unknown': 'The certificate could not be read, so there is no grade. Try again in a few minutes.',
    },
  },
  it: {
    kexClassic: (k) => ['Scambio chiavi solo classico (vulnerabile a "Harvest Now, Decrypt Later")', `Il server non accetta X25519MLKEM768. Le sessioni usano ${k ?? 'ECDHE classico'}: chi registra oggi il traffico potrà decifrarlo con un computer quantistico crittograficamente rilevante.`],
    tls13: ['TLS 1.3 supportato', 'TLS 1.3 è il prerequisito per lo scambio chiavi post-quantum.'],
    noTls13: (p) => ['TLS 1.3 non supportato', `Il server negozia ${p ?? 'una versione obsoleta'}. Senza TLS 1.3 non è possibile attivare lo scambio chiavi post-quantum.`],
    cert: (d) => [`Certificato con chiave ${d} (non quantum-safe)`, 'Tutti i certificati Web pubblici oggi usano RSA o ECDSA: è normale. Il rischio riguarda falsificazioni future, non i dati già scambiati. Secondo il calendario del NIST del 30 dicembre 2026 le curve ellittiche sotto i 384 bit (come P-256) non sono più ammesse dopo il 2027, RSA e le curve più grandi sono deprecati dopo il 2028 e il divieto generale è previsto dopo il 2032: assicurati che il tuo fornitore di certificati abbia una roadmap ML-DSA.'],
    certP256: (ca, late, which) => [`Catena del certificato con una CA P-256 (${ca})`, `Dal 15 marzo 2027 Chrome, Edge e Firefox non accettano più i certificati che dipendono da un'autorità con chiave ECDSA P-256: i visitatori vedranno un avviso a tutta pagina. Google ha scritto che la data può essere anticipata. ${late ? 'Questo certificato sarà ancora valido quel giorno: va fatto riemettere prima.' : 'Questo certificato scade prima: al rinnovo controlla che la nuova catena non contenga CA P-256.'}${which ? ` Il server usa due certificati: è coinvolto quello ${which}.` : ''}`],
    certP256Ok: ['Nessuna CA P-256 nella catena del certificato', 'Lo stop di Chrome, Edge e Firefox alle CA con chiave ECDSA P-256 (15 marzo 2027) non riguarda questo certificato.'],
    unreachable: ['Sito non analizzato', 'Non siamo riusciti a completare una connessione HTTPS. Non è una bocciatura: il sito può essere spento, non avere HTTPS o bloccare i controlli automatici.'],
    kexUnknown: ['Scambio chiavi post-quantum non verificato', 'Il server risponde, ma non alla prova con X25519MLKEM768. Può essere un firewall che blocca i messaggi TLS più grandi, oppure un rallentamento.'],
    kexSilent: ['Scambio chiavi post-quantum non verificato', 'Il server conosce il post-quantum, ma non ha risposto alla prova fatta come un browser di oggi. Può essere un firewall che blocca i messaggi TLS più grandi, oppure un rallentamento.'],
    kexPartial: (n) => ['Post-quantum attivo solo su una parte dei server', `Abbiamo provato ${n.tested} indirizzi dello stesso sito: ${n.classic === 1 ? '1 usa' : `${n.classic} usano`} ancora lo scambio chiavi classico con i browser di oggi. Un visitatore può finire su uno qualsiasi: la configurazione va resa uguale su tutti.`],
    certUnknown: ['Certificato non letto', 'Il server risponde, ma non siamo riusciti a completare la connessione per leggere il certificato.'],
    kexPq: ['Scambio chiavi post-quantum ibrido attivo', 'Il server usa X25519MLKEM768 (ML-KEM, FIPS 203) con i browser di oggi. Il traffico è protetto contro "Harvest Now, Decrypt Later".'],
    kexNotPreferred: (b) => ['Post-quantum disponibile, ma i browser non lo usano', `Il server accetta X25519MLKEM768, ma con un browser di oggi sceglie ${b}, il metodo classico. Di solito basta mettere X25519MLKEM768 al primo posto nella configurazione.`],
    kexNotOffered: (g) => ['Post-quantum disponibile, ma i browser non lo usano', `Il server accetta ${g.join(' e ')}, che i browser di oggi non offrono. Aggiungi X25519MLKEM768 al primo posto.`],
    kexDraft: ['Solo la versione bozza (Kyber draft)', 'Il server supporta X25519Kyber768Draft00, ormai sostituito dallo standard X25519MLKEM768. I browser attuali non lo offrono più e usano lo scambio chiavi classico: aggiorna la libreria TLS.'],
    tlsOld: (v) => ['Versioni di TLS obsolete ancora attive', `Il server accetta ancora ${v}. TLS 1.0 e 1.1 sono deprecati (RFC 8996): disattivali se non servono a dispositivi molto vecchi. Non cambia il voto.`],
    certTrust: (p) => ['Certificato non valido: i browser mostrano un avviso', `${{ expired: 'Il certificato è scaduto.', 'not-yet': 'Il certificato non è ancora valido.', name: 'Il certificato è intestato a un altro nome.', 'self-signed': 'Il certificato è autofirmato.' }[p] ?? "Il certificato non risale a un'autorità riconosciuta."} Finché non viene corretto il voto non supera D.`],
    certChain: ['Catena del certificato incompleta', 'Il certificato è valido, ma il server non invia quello intermedio. Molti browser lo recuperano da soli, altri programmi possono rifiutare la connessione. Finché non viene completata il voto non supera B.'],
    certExp: (n) => [n < 1 ? 'Il certificato scade entro 24 ore' : `Il certificato scade tra ${n} ${n === 1 ? 'giorno' : 'giorni'}`, "Automatizza il rinnovo (ACME): l'agilità crittografica parte da qui."],
    summary: {
      pq: 'Ottimo punto di partenza: la connessione è già protetta con crittografia post-quantum ibrida. Restano da pianificare certificati e sistemi interni.',
      'pq-badcert': 'Lo scambio chiavi è già post-quantum, ma il certificato non è valido e i browser mostrano un avviso di sicurezza. Per questo il voto non supera D.',
      'pq-unused': 'Il server accetta la crittografia post-quantum, ma con i browser di oggi usa ancora quella tradizionale. I dati in transito restano esposti al rischio "Harvest Now, Decrypt Later".',
      'pq-partial': 'Il sito risponde da più server e non tutti usano la crittografia post-quantum. Una parte dei visitatori resta esposta al rischio "Harvest Now, Decrypt Later".',
      classic: 'Il sito usa ancora solo crittografia tradizionale (RSA/ECC). I dati in transito sono esposti al rischio "Harvest Now, Decrypt Later".',
      'classic-badcert': 'Il sito usa ancora solo crittografia tradizionale (RSA/ECC) e il certificato non è valido: i browser mostrano un avviso di sicurezza.',
      unreachable: 'Non siamo riusciti a leggere il sito, quindi non diamo un voto. Può essere spento, non avere HTTPS o bloccare il controllo.',
      'kex-unknown': 'Il server non ha risposto alla prova post-quantum, nemmeno al secondo tentativo, quindi non diamo un voto. Riprova tra qualche minuto.',
      'cert-unknown': 'Non siamo riusciti a leggere il certificato, quindi non diamo un voto. Riprova tra qualche minuto.',
    },
  },
};

const finding = (id, level, [title, detail]) => ({ id, level, title, detail });

/** With a certificate that browsers reject, the grade cannot exceed D. */
const BAD_CERT_MAX = 49;
/** Without the intermediate certificate some programs cannot connect: the grade cannot exceed B. */
const CHAIN_MAX = 84;
const HYBRIDS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];

/**
 * @param {string} host
 * @param {import('../index').Probes | import('../index').Probes['pq']} probes result of probeServer(), or just the results by group name
 * @param {import('../index').CertInfo|null} cert
 * @param {{ lang?: 'en'|'it' }} [opts]
 * @returns {import('../index').Report}
 */
export function buildReport(host, probes, cert, opts = {}) {
  const t = T[opts.lang] ?? T.en;
  const { pq, oldTls = null, nodes, ...rest } = probes.pq ? probes : { pq: probes };
  // Only the results by group: the server is taken to pick the group it accepts, as if a browser had been tested
  const browser = rest.browser === undefined ? (pq.X25519MLKEM768 === 'supported' ? 'X25519MLKEM768' : null) : rest.browser;
  const findings = [];
  const accepted = HYBRIDS.filter((g) => pq[g] === 'supported');
  const browserAnswered = !!browser && browser !== 'refused';
  const partial = !!nodes && nodes.classic > 0 && nodes.classic < nodes.tested;
  const browserPq = browser === 'X25519MLKEM768' && !partial;
  const tls13 = browserAnswered || accepted.length > 0 || pq.x25519 === 'supported' || pq.X25519Kyber768Draft00 === 'supported' || cert?.protocol === 'TLSv1.3';
  const done = (status, score, grade) => ({ host, checkedAt: new Date().toISOString(), score, grade, status, hybridPq: browser === 'X25519MLKEM768' || accepted.length > 0, browserPq, summary: t.summary[status], pq, browser, oldTls, ...(nodes && { nodes }), cert, findings });
  const ungraded = (status, text) => {
    findings.unshift(finding(status, 'warn', text));
    return done(status, 0, '?');
  };

  if (!cert && !tls13 && (!oldTls || pq.X25519MLKEM768 === 'error')) return ungraded('unreachable', t.unreachable);

  // 1. Key exchange, as a current browser gets it: protects against "harvest now, decrypt later"
  let score = 0;
  let status = 'classic';
  if (partial) {
    score += 20;
    status = 'pq-partial';
    findings.push(finding('kex-partial', 'bad', t.kexPartial(nodes)));
  } else if (browserPq) {
    score += 55;
    status = 'pq';
    findings.push(finding('kex-pq', 'good', t.kexPq));
  } else if (tls13 && !browserAnswered && (pq.X25519MLKEM768 === 'supported' || (accepted.length && !browser))) {
    // Never an A on trust: without an answer to the browser-like check we do not know what visitors get
    return ungraded('kex-unknown', t.kexSilent);
  } else if (accepted.length) {
    score += 20;
    status = 'pq-unused';
    findings.push(finding('kex-unused', 'bad', accepted.includes('X25519MLKEM768') ? t.kexNotPreferred(browser) : t.kexNotOffered(accepted)));
  } else if (tls13 && pq.X25519MLKEM768 === 'error' && !browserAnswered) {
    return ungraded('kex-unknown', t.kexUnknown);
  } else if (pq.X25519Kyber768Draft00 === 'supported') {
    findings.push(finding('kex-draft', 'bad', t.kexDraft));
  } else {
    findings.push(finding('kex-classic', 'bad', t.kexClassic(cert?.keyExchange)));
  }

  // 2. TLS version
  if (tls13) {
    score += 15;
    findings.push(finding('tls13', 'good', t.tls13));
  } else {
    findings.push(finding('tls13', 'bad', t.noTls13(cert?.protocol)));
  }
  if (oldTls) findings.push(finding('tls-old', 'warn', t.tlsOld(oldTls === 'TLSv1' ? 'TLS 1.0' : 'TLS 1.1')));

  // 3. Certificate (signature): no public CA issues PQC Web certificates yet
  // Without the certificate we cannot even tell whether the server speaks TLS 1.2: never an F
  if (!cert) return ungraded('cert-unknown', t.certUnknown);
  if (cert) {
    const k = cert.keyType;
    const desc = (k === 'RSA' ? `RSA ${cert.keyBits ?? ''} bit` : k === 'EC' ? `ECDSA ${cert.curve ?? ''}` : k).trim();
    const strongClassic = (k === 'RSA' && (cert.keyBits ?? 0) >= 3072) || (k === 'EC' && cert.curve !== 'prime256v1') || k === 'ED25519';
    score += k === 'EC' || strongClassic ? 15 : 10;
    findings.push(finding('cert', 'warn', t.cert(desc)));
    const p256 = p256Status(cert);
    if (p256?.ca) findings.push(finding('cert-p256', p256.validAtCutoff ? 'bad' : 'warn', t.certP256(p256.ca, p256.validAtCutoff, p256.which)));
    else if (p256) findings.push(finding('cert-p256', 'good', t.certP256Ok));
    const rejected = certRejected(cert);
    if (rejected) findings.push(finding('cert-trust', 'bad', t.certTrust(cert.problem)));
    else if (cert.problem === 'incomplete') findings.push(finding('cert-chain', 'warn', t.certChain));
    else score += 10;
    if (cert.problem !== 'expired') {
      if (cert.daysLeft !== null && cert.daysLeft < 15) findings.push(finding('cert-exp', 'warn', t.certExp(cert.daysLeft)));
      else score += 5;
    }
    if (cert.problem === 'incomplete') score = Math.min(score, CHAIN_MAX);
    if (rejected) {
      score = Math.min(score, BAD_CERT_MAX);
      if (status === 'pq' || status === 'classic') status += '-badcert';
    }
  }
  return done(status, score, score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F');
}
