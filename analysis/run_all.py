"""Reproduce every number, table and figure in Section 6.

    python data/fetch_data.py        # once
    python -m analysis.run_all       # Studies 1-3
"""

from __future__ import annotations

import argparse

from analysis import advisories, did_registry
from ssi import benchmark

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/external")
    ap.add_argument("--out", default="results")
    ap.add_argument("--reps", type=int, default=2000)
    a = ap.parse_args()
    did_registry.run(a.data, a.out)
    advisories.run(a.data, a.out)
    benchmark.run(a.out, a.reps)
    print(f"All results written to {a.out}/")
