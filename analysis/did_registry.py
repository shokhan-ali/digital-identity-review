"""Study 1 - the W3C DID method registry (real registry data).

Source: https://github.com/w3c/did-extensions, directory methods/*.json (one
JSON file per registered DID method), at a pinned commit. Each method's
registration month is the date its JSON file was first added in the git
history. The registry was converted to one-file-per-method in November 2021,
so methods present at that conversion are labelled "registered before
2021-11" and are not dated more precisely.

The free-text field `verifiableDataRegistry` is coded into substrate
categories with the transparent keyword rules below (first matching rule
wins). Methods whose text matches no rule are coded "Other or unspecified
DLT/platform"; the rules and every coded row are written to CSV so the
coding can be audited and changed.

Usage: python -m analysis.did_registry --data data/external --out results
"""

from __future__ import annotations

import argparse
import collections
import csv
import glob
import json
import os
import re
import subprocess

# (category, regex) - order matters: first match wins
RULES = [
    ("Ledger-independent / self-certifying",
     r"\b(peer|none|no persistent|self-certifying|generative|ledger[- ]?(agnostic|independent)|keri|mainline dht|nostr|scuttlebutt|holochain|caip-1[09]|storage location agnostic|did specification|decentralized identifiers)\b"),
    ("Web, DNS or PKI",
     r"\b(web|https?|dns|domain name|jwks|oauth|oidc|x\.?509|pki|gnu name system|plc\.directory)\b"),
    ("Permissioned or consortium ledger",
     r"\b(hyperledger|fabric|indy|besu|quorum|corda|fisco|chainmaker|alastria|lacchain|sovrin|consortium|alliance|ccf|confidential consortium|private network|national|china|chinese|shanghai|great wall|inspur|netease|sinochain|straitschain|kschain|tichain|grgchain|tmchain|cotchain|bluchain|san cloudchain|bsn|vbsn|korea mobile|andorra|turkey|ishare|nuts network|europeanpublic)\b"),
    ("Public blockchain",
     r"\b(ethereum|evm|eip155|bitcoin|btc|bsv|solana|polygon|matic|cardano|tezos|algorand|stellar|celo|tron|binance|bsc|near|sui|arweave|cosmos|cosmwasm|iota|hedera|arbitrum|base l2|base,|chain id 8453|zilliqa|neo[23]?|eosio|antelope|ontology|klaytn|everscale|ardor|icon|metadium|platon|iotex|ckb|chia|elastos|algorand|kilt|cheqd|concordium|dock|factom|veres one|rchain|ocean protocol|zcash|filecoin|peaq|ixo|moac|blockcore|yadacoin|dimecoin|hypersign|aergo|tenzro|infrablockchain|klayr|safe|public blockchains?)\b"),
    ("Content-addressed storage",
     r"\b(ipfs|ipns|ceramic)\b"),
]
AI_AGENT = re.compile(r"(\bagent|\ba2a\b|\bmcp\b|\bai\b|\bllm|cha2a|openagenet|openA2A)", re.I)


def code_registry(text: str) -> str:
    t = re.sub(r"<[^>]+>", " ", text or "").lower().strip()
    if not t or t in {"blockchain", "vp", "qes", "twit"}:
        return "Other or unspecified DLT/platform"
    for cat, rx in RULES:
        if re.search(rx, t, re.I):
            return cat
    return "Other or unspecified DLT/platform"


def added_dates(repo: str) -> dict:
    out = subprocess.run(
        ["git", "-C", repo, "log", "--diff-filter=A", "--format=@@%ad", "--date=short", "--name-only", "--", "methods/"],
        check=True, capture_output=True, text=True).stdout
    dates, cur = {}, None
    for line in out.splitlines():
        if line.startswith("@@"):
            cur = line[2:]
        elif line.startswith("methods/") and line.endswith(".json"):
            dates[os.path.basename(line)[:-5]] = cur  # log is newest-first: keep overwriting -> earliest
    return dates


def run(data_dir: str, out_dir: str) -> None:
    repo = os.path.join(data_dir, "did-extensions")
    os.makedirs(out_dir, exist_ok=True)
    dates = added_dates(repo)
    rows = []
    for f in sorted(glob.glob(os.path.join(repo, "methods", "*.json"))):
        m = json.load(open(f))
        name = os.path.basename(f)[:-5]
        vdr = str(m.get("verifiableDataRegistry", "") or "")
        d = dates.get(name, "")
        text_for_ai = " ".join([name, vdr, str(m.get("contactName", ""))])
        rows.append({
            "method": name, "status": m.get("status", ""), "verifiable_data_registry": re.sub(r"<[^>]+>", "", vdr).strip(),
            "category": code_registry(vdr), "first_added": d,
            "period": "registered before 2021-11" if d < "2021-12-01" else d[:4],
            "ai_agent_related": bool(AI_AGENT.search(text_for_ai)),
            "has_specification": bool(str(m.get("specification", "")).strip()),
        })
    with open(os.path.join(out_dir, "study1_did_methods_coded.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    cats = sorted({r["category"] for r in rows})
    periods = ["registered before 2021-11"] + sorted({r["period"] for r in rows if r["period"][0].isdigit()})
    tab = collections.Counter((r["period"], r["category"]) for r in rows)
    with open(os.path.join(out_dir, "study1_did_category_by_period.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["period"] + cats + ["total", "ai_agent_related"])
        for p in periods:
            tot = sum(tab[(p, c)] for c in cats)
            ai = sum(1 for r in rows if r["period"] == p and r["ai_agent_related"])
            w.writerow([p] + [tab[(p, c)] for c in cats] + [tot, ai])
    with open(os.path.join(out_dir, "study1_coding_rules.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["order", "category", "regex"])
        for i, (c, rx) in enumerate(RULES, 1):
            w.writerow([i, c, rx])

    total = len(rows)
    print(f"{total} methods; status: {collections.Counter(r['status'] for r in rows)}")
    for c, n in collections.Counter(r["category"] for r in rows).most_common():
        print(f"  {c}: {n} ({n / total:.1%})")
    print("AI/agent-related:", [(r['method'], r['first_added']) for r in rows if r["ai_agent_related"]])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/external")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    run(a.data, a.out)
