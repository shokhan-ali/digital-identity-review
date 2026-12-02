"""Study 2 - identity-related vulnerabilities in the GitHub Advisory Database.

Source: https://github.com/github/advisory-database, all GitHub-reviewed
advisories (advisories/github-reviewed/**.json, OSV format) at a pinned commit.

An advisory is "identity-related" if any of its CWE identifiers falls in one of
four families defined from the MITRE CWE catalogue:

  authentication   CWE-287 and its children/relatives (288-309, 1390, 1391)
  credentials      credential storage/protection/strength (255-263, 521-523,
                   549, 620, 640, 798, 916)
  session          session management (384, 565, 613, 614, 1004)
  token/signature  verification of data authenticity, signatures and
                   certificates (345, 346, 347, 295, 296, 297, 299)

Access-control CWEs (285, 639, 862, 863) are reported separately as
"authorization", because they concern what an identified user may do rather
than establishing identity.

Separately, advisories affecting identity-infrastructure packages are found
by package-name rules (JWT/JOSE, OAuth/OIDC, SAML, WebAuthn/FIDO/passkeys,
DID/verifiable-credential/SSI libraries, identity servers); short terms such as
"did" or "ssi" must be whole name tokens to avoid false matches.

Usage: python -m analysis.advisories --data data/external --out results
"""

from __future__ import annotations

import argparse
import collections
import csv
import glob
import json
import math
import os
import re

import numpy as np
from scipy import stats

FAMILIES = {
    "authentication": {287, 288, 289, 290, 291, 293, 294, 302, 303, 304, 305, 306, 307, 308, 309, 1390, 1391},
    "credentials": {255, 256, 257, 258, 259, 260, 261, 262, 263, 521, 522, 523, 549, 620, 640, 798, 916},
    "session": {384, 565, 613, 614, 1004},
    "token_signature": {295, 296, 297, 299, 345, 346, 347},
}
AUTHZ = {285, 639, 862, 863}
# substrings that are specific enough to match anywhere in a package name
IDENTITY_SUBSTR = ("jwt", "jose", "oauth", "oidc", "openid", "saml", "webauthn", "passkey", "keycloak", "auth0",
                   "identityserver", "zitadel", "authentik", "authelia", "casdoor", "kratos", "verifiable",
                   "didcomm", "credential", "fido")
# short terms that must be a whole token (name split on non-alphanumerics)
IDENTITY_TOKENS = {"did", "ssi", "indy", "aries", "dex", "hydra", "mdoc", "mdl", "u2f", "jws", "jwk", "vc"}


def is_identity_package(name: str) -> bool:
    n = (name or "").lower()
    if any(s in n for s in IDENTITY_SUBSTR):
        return True
    return bool(set(re.split(r"[^a-z0-9]+", n)) & IDENTITY_TOKENS)


SEV = ["LOW", "MODERATE", "HIGH", "CRITICAL"]


def cwes(adv) -> set:
    out = set()
    for c in (adv.get("database_specific", {}) or {}).get("cwe_ids", []) or []:
        m = re.match(r"CWE-(\d+)", c)
        if m:
            out.add(int(m.group(1)))
    return out


def run(data_dir: str, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    files = glob.glob(os.path.join(data_dir, "advisory", "advisories", "github-reviewed", "**", "*.json"), recursive=True)
    rows = []
    for f in files:
        a = json.load(open(f))
        if a.get("withdrawn"):
            continue
        cs = cwes(a)
        fam = [k for k, v in FAMILIES.items() if cs & v]
        pkgs = [(x.get("package", {}) or {}) for x in a.get("affected", []) or []]
        names = [p.get("name", "") for p in pkgs]
        rows.append({
            "id": a["id"], "year": int(a["published"][:4]),
            "severity": (a.get("database_specific", {}) or {}).get("severity", "") or "",
            "ecosystem": pkgs[0].get("ecosystem", "") if pkgs else "",
            "package": names[0] if names else "",
            "has_cwe": bool(cs),
            "identity": bool(fam), "families": ";".join(fam),
            "authorization": bool(cs & AUTHZ),
            "identity_package": any(is_identity_package(n) for n in names),
            "cwes": ";".join(f"CWE-{c}" for c in sorted(cs)),
        })
    n = len(rows)
    with_cwe = [r for r in rows if r["has_cwe"]]
    years = list(range(2017, max(r["year"] for r in rows) + 1))

    # 2a. share per year (denominator: advisories with at least one CWE)
    per_year = []
    for y in years:
        ry = [r for r in with_cwe if r["year"] == y]
        k = sum(r["identity"] for r in ry)
        authz = sum(r["authorization"] for r in ry)
        fams = {f: sum(f in r["families"].split(";") for r in ry) for f in FAMILIES}
        per_year.append({"year": y, "advisories_with_cwe": len(ry), "identity_related": k,
                         "identity_share": round(k / len(ry), 4) if ry else float("nan"),
                         "authorization_related": authz, **{f"fam_{f}": v for f, v in fams.items()}})
    with open(os.path.join(out_dir, "study2_identity_by_year.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(per_year[0]))
        w.writeheader()
        w.writerows(per_year)

    # trend: logistic regression of identity (0/1) on year, by IRLS
    X = np.array([[1.0, r["year"] - 2020] for r in with_cwe if r["year"] >= 2017])
    Y = np.array([float(r["identity"]) for r in with_cwe if r["year"] >= 2017])
    beta = np.zeros(2)
    for _ in range(50):
        p = 1 / (1 + np.exp(-X @ beta))
        H = (X * (p * (1 - p))[:, None]).T @ X
        step = np.linalg.solve(H, X.T @ (Y - p))
        beta += step
        if np.abs(step).max() < 1e-10:
            break
    se = np.sqrt(np.diag(np.linalg.inv(H)))
    z = beta[1] / se[1]
    trend = {"odds_ratio_per_year": round(float(np.exp(beta[1])), 4),
             "or_ci_low": round(float(np.exp(beta[1] - 1.96 * se[1])), 4),
             "or_ci_high": round(float(np.exp(beta[1] + 1.96 * se[1])), 4),
             "p_value": float(f"{2 * stats.norm.sf(abs(z)):.3g}")}

    # 2b. severity comparison (identity vs other, advisories with CWE and severity)
    sev_tab = np.array([[sum(1 for r in with_cwe if r["identity"] == g and r["severity"] == s) for s in SEV] for g in (True, False)])
    chi2, p_sev, dof, _ = stats.chi2_contingency(sev_tab)
    cramer = math.sqrt(chi2 / (sev_tab.sum() * (min(sev_tab.shape) - 1)))
    hc = lambda g: sev_tab[0 if g else 1][2:].sum() / sev_tab[0 if g else 1].sum()
    severity = {"identity_high_or_critical": round(float(hc(True)), 4), "other_high_or_critical": round(float(hc(False)), 4),
                "chi2": round(float(chi2), 2), "dof": int(dof), "p_value": float(f"{p_sev:.3g}"), "cramers_v": round(cramer, 4)}
    with open(os.path.join(out_dir, "study2_severity.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["group"] + SEV)
        w.writerow(["identity_related"] + list(sev_tab[0]))
        w.writerow(["other"] + list(sev_tab[1]))

    # 2c. identity-infrastructure packages
    ip = [r for r in rows if r["identity_package"]]
    top_cwe = collections.Counter(c for r in ip for c in r["cwes"].split(";") if c).most_common(10)
    top_pkg = collections.Counter(r["package"] for r in ip).most_common(15)
    eco = collections.Counter(r["ecosystem"] for r in ip).most_common(10)
    ip_sev = collections.Counter(r["severity"] for r in ip)
    with open(os.path.join(out_dir, "study2_identity_packages.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "item", "count"])
        for c, k in top_cwe:
            w.writerow(["cwe", c, k])
        for c, k in top_pkg:
            w.writerow(["package", c, k])
        for c, k in eco:
            w.writerow(["ecosystem", c, k])
        for s in SEV:
            w.writerow(["severity", s, ip_sev.get(s, 0)])

    summary = {"advisories_reviewed": n, "with_cwe": len(with_cwe),
               "identity_related": sum(r["identity"] for r in with_cwe),
               "identity_share_overall": round(sum(r["identity"] for r in with_cwe) / len(with_cwe), 4),
               "authorization_related": sum(r["authorization"] for r in with_cwe),
               **{f"family_{f}": sum(f in r["families"].split(";") for r in with_cwe) for f in FAMILIES},
               "identity_package_advisories": len(ip),
               "identity_package_identity_cwe_share": round(sum(r["identity"] for r in ip if r["has_cwe"]) / max(1, sum(r["has_cwe"] for r in ip)), 4),
               **{f"trend_{k}": v for k, v in trend.items()}, **{f"severity_{k}": v for k, v in severity.items()}}
    with open(os.path.join(out_dir, "study2_summary.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary))
        w.writeheader()
        w.writerow(summary)
    for k, v in summary.items():
        print(f"{k}: {v}")
    for r in per_year:
        print(r)
    print("top CWE in identity packages:", top_cwe)
    print("top packages:", top_pkg)
    print("ecosystems:", eco)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/external")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    run(a.data, a.out)
