# Post-quantum readiness of the top 1,000 Italian websites (December 2026)

Open, aggregate dataset of the **Quantumera post-quantum readiness study**, run on 10 December 2026
with this tool. Full write-up:
[English](https://quantumera.it/en/guide/italy-post-quantum-readiness-study-2026/) ·
[Italiano](https://quantumera.it/guide/studio-siti-italiani-post-quantum-2026/).

## Key findings

- **55.1%** of the 931 reachable HTTPS sites accept the hybrid post-quantum key exchange **X25519MLKEM768** (NIST FIPS 203, ML-KEM).
- 28.1% run TLS 1.3 without post-quantum; 16.8% do not support TLS 1.3 at all.
- Behind **Cloudflare**: 96.9% post-quantum. On other hosting: 44.3%.
- Public administration: 48.0%. Universities: 21.6%.

## Files

| File | Content |
|---|---|
| `summary.csv` | Sample size, reachability and the three TLS outcomes |
| `segments.csv` | Post-quantum and TLS 1.3 share by hosting (Cloudflare vs other) and by popularity band |
| `sectors.csv` | Public administration and universities (manual domain classification) |
| `grades.csv` | Distribution of the A-F readiness grade |

## Method

- **Sample:** the 1,000 most popular `.it` domains in the [Tranco list](https://tranco-list.eu/) (December 2026).
- **Test:** this repository's raw TLS 1.3 probe (one ClientHello per key-exchange group, empty key_share, HelloRetryRequest detection) plus a normal handshake for the certificate. Port 443, apex domain, one run per domain.
- **Cloudflare:** identified from the IP ranges published by Cloudflare.
- **Popularity bands** use the rank among the reachable `.it` domains of the sample.
- **Limits:** a single point in time; sites behind several front ends may answer differently on other runs; the homepage host only.
- **Privacy:** only aggregates are published. Results for individual sites are not released.

## License and citation

Data released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Please cite:

> Quantumera (2026). *Post-quantum readiness of the top 1,000 Italian websites, December 2026.* https://quantumera.it/en/guide/italy-post-quantum-readiness-study-2026/

See also [`CITATION.cff`](../../CITATION.cff).
