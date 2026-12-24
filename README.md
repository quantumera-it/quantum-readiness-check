# Quantum Readiness Check

[![test](https://github.com/quantumera-it/quantum-readiness-check/actions/workflows/test.yml/badge.svg)](https://github.com/quantumera-it/quantum-readiness-check/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![Try it online](https://img.shields.io/badge/try%20it%20online-quantumera.it-6ee7f9)](https://quantumera.it)

**Does your website already protect its traffic against quantum computers?**
This tool checks whether a server accepts the hybrid post-quantum TLS key exchange
**X25519MLKEM768** (ML-KEM, NIST FIPS 203) and grades its quantum readiness from **A to F**.

It is the open source engine behind the free online check at **[quantumera.it](https://quantumera.it)**.

🇮🇹 [Leggi in italiano](#italiano)

---

## Why it matters

Attackers can record encrypted traffic today and decrypt it once a cryptographically
relevant quantum computer exists (*harvest now, decrypt later*). Hybrid post-quantum key
exchange closes that gap, and Chrome, Edge, Firefox and Safari already offer
X25519MLKEM768 by default. The question is whether **your server** accepts it.

## How it works

1. **Raw TLS 1.3 probe.** For each key-exchange group it sends a hand-built ClientHello that offers
   *only that group* with an *empty key_share*. A server that supports the group answers with a
   HelloRetryRequest selecting it; otherwise it sends an alert or picks something else.
   This needs no post-quantum support on the client side, so it works with any Node.js/OpenSSL version.
   Groups checked: `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB),
   `X25519Kyber768Draft00` (0x6399, obsolete draft) and classic `x25519`.
2. **Certificate inspection.** A normal handshake reads the TLS version, cipher and certificate
   key (RSA/ECDSA size and curve), chain validity and expiry.
   It also tells whether a **CA in the chain uses an ECDSA P-256 key**: Chrome, Edge and Firefox stop
   accepting those chains on [15 March 2027](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
   ([what to do](https://quantumera.it/en/guide/p-256-certificates-chrome-edge-firefox-march-2027/)).
   Only the CA keys count, not the key of the site certificate. This does not change the grade.
   Servers with both an RSA and an ECDSA certificate are checked on both.
3. **Hosting detection** (best effort). HTTP headers, nameservers and the `Server` header tell
   whether the site runs on Cloudflare, a CDN, a platform, a shared host or nginx/Apache/LiteSpeed/IIS,
   and the report links to the matching step-by-step upgrade guide.
4. **Grade.** Post-quantum key exchange weighs 55/100, TLS 1.3 15, the certificate up to 30.
   See [`src/report.js`](src/report.js) for the exact scoring.

Safe by default: only public DNS names on port 443 are accepted, and every resolved address
must be public (SSRF and DNS-rebinding guard), so you can expose it in a web service.

## Usage

Requires Node.js 20 or newer. No dependencies.

```bash
npx github:quantumera-it/quantum-readiness-check example.com
```

or clone it:

```bash
git clone https://github.com/quantumera-it/quantum-readiness-check.git
cd quantum-readiness-check
node bin/cli.js example.com another-site.org
```

Example output:

```
example.com  Grade A (95/100)
  Good starting point: the connection is already protected with hybrid post-quantum cryptography. ...
  ✔ Hybrid post-quantum key exchange enabled
  ✔ TLS 1.3 supported
  ! Certificate with RSA 2048 bit key (not quantum-safe)
  groups: X25519MLKEM768=supported  SecP256r1MLKEM768=not_supported  X25519Kyber768Draft00=not_supported  x25519=supported
```

Options:

| Option | Description |
| --- | --- |
| `--json` | full report as JSON |
| `--lang it` | findings in Italian (default `en`) |
| `--fail-under B` | exit code 1 if any grade is worse than B (for CI pipelines) |
| `--timeout 6000` | per-probe timeout in ms |
| `--allow-private` | allow IPs, private addresses and other ports (testing your own servers) |
| `--no-hosting` | skip CDN / hosting detection |

### In CI

```yaml
- run: npx github:quantumera-it/quantum-readiness-check www.example.com --fail-under B
```

### As a library

```js
import { runCheck } from 'quantum-readiness-check';

const report = await runCheck('example.com', { lang: 'en' });
console.log(report.grade, report.hybridPq, report.pq.X25519MLKEM768);
```

`runCheck` returns `{ host, grade, score, hybridPq, summary, pq, cert, findings, provider, guide }`.
Lower-level helpers are exported too: `probeGroup`, `inspectCertificate`, `inspectCertificates`, `buildClientHello`,
`parseServerResponse`, `buildReport`, `chainCas`, `p256Status`, `detectProvider`, `parseTarget`, `isPublicIP`. Types are in
[`index.d.ts`](index.d.ts).

## Tests

```bash
npm test
```

The tests start local TLS servers (hybrid PQ, classical only, TLS 1.2 only) and need the
`openssl` command. The hybrid test runs only where Node is built with OpenSSL 3.5+ (ML-KEM).

## Limits

- It checks the public HTTPS endpoint only, not mail servers, VPNs, APIs on other ports or internal systems.
- Certificates: no public CA issues post-quantum (ML-DSA) Web certificates yet, so every site gets a
  warning there. That is expected.
- A server behind a TLS-inspecting proxy or firewall shows the proxy's configuration.

## Open data: Italy study (December 2026)

We used this tool to test the top 1,000 `.it` websites on 10 December 2026: **55.1%** of the 931
reachable HTTPS sites already accept X25519MLKEM768 (96.9% behind Cloudflare, 44.3% elsewhere;
public administration 48.0%, universities 21.6%). Aggregate data (CSV, CC BY 4.0) and method:
[`data/italy-top1000-2026-12/`](data/italy-top1000-2026-12/). Full write-up on
[quantumera.it](https://quantumera.it/en/guide/italy-post-quantum-readiness-study-2026/).

## How to cite

> Quantumera (2026). *Quantum Readiness Check* [software]. https://github.com/quantumera-it/quantum-readiness-check
>
> Quantumera (2026). *Post-quantum readiness of the top 1,000 Italian websites, December 2026.* https://quantumera.it/en/guide/italy-post-quantum-readiness-study-2026/

GitHub's "Cite this repository" button uses [`CITATION.cff`](CITATION.cff).

## Learn more

Step-by-step guides (Cloudflare, nginx, Apache, shared hosting…), deadlines (NIST IR 8547, EU roadmap)
and the free online check with an emailed report: **[quantumera.it](https://quantumera.it)**.

## License

[MIT](LICENSE) © 2026 [Quantumera](https://quantumera.it). Security issues: see [SECURITY.md](SECURITY.md).

---

## Italiano

**Il tuo sito protegge già il traffico dai computer quantistici?**
Questo strumento verifica se un server accetta lo scambio chiavi TLS post-quantum ibrido
**X25519MLKEM768** (ML-KEM, NIST FIPS 203) e assegna un voto di prontezza quantistica da **A a F**.

È il motore open source del test gratuito di **[quantumera.it](https://quantumera.it)**.

### Perché conta

Chi registra oggi il traffico cifrato potrà decifrarlo quando esisterà un computer quantistico
crittograficamente rilevante (*Harvest Now, Decrypt Later*). Lo scambio chiavi post-quantum ibrido
chiude questo rischio, e Chrome, Edge, Firefox e Safari offrono già X25519MLKEM768 di default.
La domanda è se **il tuo server** lo accetta.

### Come funziona

1. **Sonda TLS 1.3 grezza:** per ogni gruppo invia un ClientHello che offre solo quel gruppo con una
   key_share vuota. Se il server lo supporta risponde con un HelloRetryRequest che lo seleziona.
   Non serve supporto post-quantum lato client: funziona con qualsiasi versione di Node.js/OpenSSL.
2. **Certificato:** versione TLS, cifrario, chiave del certificato (RSA/ECDSA), validità e scadenza.
   Segnala anche se una **CA della catena usa una chiave ECDSA P-256**: Chrome, Edge e Firefox smettono di
   accettarla dal 15 marzo 2027 ([cosa fare](https://quantumera.it/guide/certificati-p-256-chrome-edge-firefox-marzo-2027/)).
   L'avviso non cambia il voto. Se il server ha un certificato RSA e uno ECDSA, controlla entrambi.
3. **Hosting:** riconosce Cloudflare, CDN, piattaforme, hosting condivisi (Aruba, Register.it,
   SiteGround, IONOS…) o il web server, e rimanda alla guida giusta su
   [quantumera.it/diventa-quantum-safe](https://quantumera.it/diventa-quantum-safe/).
4. **Voto:** lo scambio chiavi post-quantum vale 55/100, TLS 1.3 15, il certificato fino a 30.

### Uso

Serve Node.js 20 o superiore, nessuna dipendenza.

```bash
npx github:quantumera-it/quantum-readiness-check tuosito.it --lang it
```

Opzioni utili: `--json` (report completo), `--fail-under B` (esce con errore se il voto è peggiore di B,
utile nelle pipeline CI), `--allow-private` (per testare i tuoi server interni).

Non vuoi usare il terminale? Fai il test gratis su **[quantumera.it](https://quantumera.it)**:
ricevi il voto subito e il report completo con il piano d'azione via email.

### Licenza

[MIT](LICENSE) © 2026 [Quantumera](https://quantumera.it).

### Dati aperti

Studio di dicembre 2026 sui 1.000 siti `.it` più visitati: il 55,1% accetta già X25519MLKEM768.
Dati aggregati (CSV, CC BY 4.0) in [`data/italy-top1000-2026-12/`](data/italy-top1000-2026-12/),
articolo completo su [quantumera.it](https://quantumera.it/guide/studio-siti-italiani-post-quantum-2026/).
