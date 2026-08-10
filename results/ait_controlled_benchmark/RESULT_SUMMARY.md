# AIT Controlled-Benchmark Summary

Eight AIT testbed scenarios yielded 306,635 eligible Suricata alerts and
133,248 unique directed protocol/5-tuple/time-contained reference pairs
(43.45% unique-reference coverage). Ambiguous and zero-candidate alerts were
excluded fail-closed rather than forced into the reference set.

## Selected pooled results

| Perturbation | Method | Precision | Recall | F1 | False-link rate |
|---|---|---:|---:|---:|---:|
| 25% identifier reuse | Identifier only | 0.6951 | 1.0000 | 0.8201 | 0.3049 |
| 25% identifier reuse | Identifier + time/tuple audit | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| 25% missing identifiers | Identifier + time/tuple audit | 1.0000 | 0.7502 | 0.8572 | 0.0000 |
| 50% missing identifiers | Identifier + time/tuple audit | 1.0000 | 0.5005 | 0.6672 | 0.0000 |
| 100% missing identifiers | Identifier + time/tuple audit | undefined | 0.0000 | 0.0000 | 0.0000 |
| 25% leading retention | Identifier + time/tuple audit | 1.0000 | 0.2583 | 0.4106 | 0.0000 |
| 25% trailing retention | Identifier + time/tuple audit | 1.0000 | 0.2520 | 0.4026 | 0.0000 |
| 25% reuse + 25% leading retention | Identifier window | 0.7009 | 0.2583 | 0.3775 | 0.2991 |
| 25% reuse + 25% leading retention | Identifier + time/tuple audit | 1.0000 | 0.2583 | 0.4106 | 0.0000 |
| 25% reuse + 25% trailing retention | Identifier window | 0.6969 | 0.2520 | 0.3702 | 0.3031 |
| 25% reuse + 25% trailing retention | Identifier + time/tuple audit | 1.0000 | 0.2520 | 0.4026 | 0.0000 |

The predeclared plus/minus 30-second tolerance made the tested 0--30-second
jitter cells unchanged. The sweep comprised 226 conditions with five fixed
seeds for stochastic cells and 500 baseline bootstrap replicates. Independent
recomputation checked 8,136 metric rows without discrepancies; a full rerun
made all nine deterministic artifacts byte-identical.

## Claim boundary

This is externally sourced controlled/testbed mechanism evidence, not
independent operational validation. The resolved Route A reference pairs use
the same directed tuple and timing fields later inspected by the time/tuple
comparators. Private-firewall and AIT prevalence or performance values must not
be pooled.

<!-- Date/time: 2026-08-10 04:03 +03:00 | Tool: Codex | Model: GPT-5 | Operation ID: fw3-comcom-ait-integration-public-repo-20260810 -->
