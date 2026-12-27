# Minimal reproduction

One script, two artifacts, no registration. Requires only `git`, `bash`, `python3` (stdlib).

```bash
bash reproduce/reproduce.sh
```

What it does:
1. clean depth-1 clones of [verifier-divergence-corpus](https://github.com/DSHCorrectover/verifier-divergence-corpus) and [ccs-conformance-vectors](https://github.com/DSHCorrectover/ccs-conformance-vectors)
2. hash-level: `sha256sum -c manifest.sha256` against bytes (verifier-divergence-corpus)
3. vector-level: independent checker over the v1.4.0 conformance group (66/66 cases, 73/73 receipts)

Writes `verification-report.json` next to your cwd (per-artifact PASS/FAIL, pinned commits, timestamp). Exit 0 only if everything passes — **a disagreement between your run and our published verdicts is a reportable finding**, not a failure to hide: open an issue with the report attached.

An example report from a clean run is checked in: `verification-report-20261227.json`. Docker path: experimental (not yet published — do not trust unverified instructions).
