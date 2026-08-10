# AIT Benchmark Data Acquisition

The raw AIT archives are intentionally not mirrored in this repository. They
remain available from the official Zenodo records under CC BY 4.0:

- [AIT Network Data Set (AIT-NDS), record 6610489](https://zenodo.org/records/6610489)
- [AIT Alert Data Set (AIT-ADS), record 8263181](https://zenodo.org/records/8263181)

Download the following files to the benchmark scratch directory's
`data_inputs/` folder. The complete download set is 369,892,048 bytes.

| Record | File | Bytes | Publisher MD5 | Verified SHA-256 | Direct download |
|---:|---|---:|---|---|---|
| 6610489 | `wilson_netflows.zip` | 56,386,626 | `2c10183cf7aca03e9fb80408a360f34c` | `130d9c0cdafc5a958db38ce05ebf8965618e5936c0a604af71dfa32639812749` | [download](https://zenodo.org/api/records/6610489/files/wilson_netflows.zip/content) |
| 6610489 | `shaw_netflows.zip` | 37,791,047 | `25c5a62572d37f088353cf7bbd58f590` | `c9c432b6eb64b89ba6c941dcd2cd3b13a7d57236fd92cc9c5c1d1bbab5cdeacb` | [download](https://zenodo.org/api/records/6610489/files/shaw_netflows.zip/content) |
| 6610489 | `santos_netflows.zip` | 25,726,503 | `e217db1c0307a8966db9e79609789fcb` | `72a37bb3e69a4e17103bacdd75d50817427bdfb6deaf06430ba3b942d462e328` | [download](https://zenodo.org/api/records/6610489/files/santos_netflows.zip/content) |
| 6610489 | `russellmitchell_netflows.zip` | 20,849,591 | `290aa5b8b0a9d0515b7e99329c467364` | `760e37d2c862c72604920cc1334768d8e582056b6979a3b160923b73525b0186` | [download](https://zenodo.org/api/records/6610489/files/russellmitchell_netflows.zip/content) |
| 6610489 | `wardbeck_netflows.zip` | 34,616,579 | `3a73afcaef00a1bbe53f1c39060c2f17` | `9269999153f6a08522045d3f9102e6005ce719e7b1cd51ff4034455930d19a52` | [download](https://zenodo.org/api/records/6610489/files/wardbeck_netflows.zip/content) |
| 6610489 | `harrison_netflows.zip` | 31,245,912 | `840224491fb31d548e7ee0ecbd951db5` | `3b4a0cbe9355b65890a8364a6309c5ac9da50b88095dee9d608dd91c13398834` | [download](https://zenodo.org/api/records/6610489/files/harrison_netflows.zip/content) |
| 6610489 | `fox_netflows.zip` | 25,870,023 | `d3024ef6033fbd45982464f6b6f50984` | `e2bfacdfe9822109c807300f941d0a0c9fa1b370bcf2822fd12f27ed23928381` | [download](https://zenodo.org/api/records/6610489/files/fox_netflows.zip/content) |
| 6610489 | `wheeler_netflows.zip` | 41,199,118 | `2c45193c0babc8ec45f356f3e39118a6` | `d328705dbd6df28e225274624b830e6be2589a2339929daaa0f7154ba33859c8` | [download](https://zenodo.org/api/records/6610489/files/wheeler_netflows.zip/content) |
| 8263181 | `ait_ads.zip` | 96,202,946 | `43db6b1f0996e0024befd617706c50e9` | `9f0595c4ebe56ac9223763881f55369dd4f249a8108064e4ae108eb3309aeeb9` | [download](https://zenodo.org/api/records/8263181/files/ait_ads.zip/content) |
| 8263181 | `labels.csv` | 3,703 | `60ff33796c77fd2136c4d1a4bc841bd9` | `633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0` | [download](https://zenodo.org/api/records/8263181/files/labels.csv/content) |

The benchmark runner does not open `labels.csv`; it is retained in the
publisher-defined download set only. Verify every SHA-256 value before running
the preflight. No raw archive or expanded row-level AIT record is part of the
curated Git package.

<!-- Date/time: 2026-08-10 04:03 +03:00 | Tool: Codex | Model: GPT-5 | Operation ID: fw3-comcom-ait-integration-public-repo-20260810 -->
