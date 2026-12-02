# digital-identity-review

Code, coding rules and derived results for the article:

> **Omar, S. A.** *Digital Identity in the Age of Artificial Intelligence: A Critical Review of Decentralized Identity, Privacy, and Trust Frameworks.*

The repository reproduces every number, table and figure in **Section 6 (Empirical Study)**.

| Study | Data | Script | Outputs |
|---|---|---|---|
| 1. DID method ecosystem | W3C DID extensions registry, commit `2e81a0e` (282 methods) | `analysis/did_registry.py` | `results/study1_*.csv` |
| 2. Identity-related vulnerabilities | GitHub Advisory Database, reviewed advisories, commit `f487227` (36,891 advisories) | `analysis/advisories.py` | `results/study2_*.csv` |
| 3. Cost, minimisation and linkability of selective disclosure | Measurements of an RFC 9901 SD-JWT implementation with did:key | `ssi/benchmark.py` | `results/study3*.csv` |

## Reproduce

```bash
git clone https://github.com/shokhan-ali/digital-identity-review.git
cd digital-identity-review
pip install -r requirements.txt
python data/fetch_data.py          # downloads both datasets at pinned commits (~350 MB)
python -m analysis.run_all         # Studies 1-3 -> results/
python -m unittest discover -s tests
```

Studies 1 and 2 reproduce exactly from the pinned commits. Study 3 measures
real cryptographic operations, so absolute timings depend on the machine
(the environment used for the article is in `results/study3_environment.csv`);
sizes, linkability results and all relative findings are deterministic in structure.

## Methods in brief

- **Study 1.** Each registry entry's free-text *verifiable data registry* is coded
  into six substrate categories by ordered keyword rules (`results/study1_coding_rules.csv`);
  every coded row is in `results/study1_did_methods_coded.csv` for audit.
  Registration date = first git commit of the method file; methods present at the
  November 2021 conversion to one-file-per-method are grouped as "before Nov 2021".
- **Study 2.** Advisories are identity-related if any CWE is in the authentication,
  credential, session or token/signature families (listed in `analysis/advisories.py`).
  Trend: logistic regression of identity status on year. Severity: chi-squared test, Cramér's V.
- **Study 3.** did:key (Ed25519, P-256), compact JWS (EdDSA, ES256) and SD-JWT with
  Key Binding per RFC 9901 are implemented in `ssi/primitives.py` on the `cryptography`
  library. Timings: median of 2,000 repetitions after warm-up, bootstrap 95% CI.
  Linkability: share of verifier pairs whose presentations share a high-entropy value.

## Layout

```
analysis/   did_registry.py, advisories.py, run_all.py
ssi/        primitives.py (did:key, JWS, SD-JWT), benchmark.py
data/       fetch_data.py (raw data are downloaded, not redistributed)
results/    derived CSV results used in the article
tests/      unit tests
```

## Licence and citation

Code: MIT (`LICENSE`). Data remain under the terms of their owners
(W3C; GitHub Advisory Database, CC-BY 4.0). See `CITATION.cff`.
