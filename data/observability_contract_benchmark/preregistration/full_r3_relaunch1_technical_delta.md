# Full-r3 Relaunch 1 Teknik Delta ve Yeniden Yetkilendirme Kanıtı

Date/time: 2026-08-27 18:48 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

## Fail-closed olay

İlk tam koşum adayı `attempt20_full_r3_single_revision`, confirmatory invocation
başlamadan `F1/build` image-ID kapısında durdu. Terminal kaydı `0/576`, exit code
`1`, partial preservation `true` ve raw final/partial dizin sayıları `0/0`'dır.
Korunan yerel kanıtlar
`remote_artifacts/full_r3_attempt20_prelaunch_failure/` altındadır.

- `terminal_status.json` SHA-256:
  `E33AD21AE0093650E8979B23E2D56EAA769B0D5F1A7BA9F2861887DF4A0C056A`
- `F1_build.log` SHA-256:
  `A3C257DCB31634D9BD8586EE345DBB1CAC1F1C182C90708CB0F96E4812213D34`
- Paket manifest/harness doğrulaması ve generator self-test PASS; T1/T2 çekilen
  image-ID'ler kayıtlı ID'lerle eşleşti.

## Kök neden

Dondurulan F1 üst OCI index ID'si BuildKit provenance attestation'ını içeriyordu.
Aynı Dockerfile ve cache-identical katmanlar yeniden kurulduğunda attestation
manifesti değişti; `docker image inspect .Id` bu nedenle ön-kayıtlı
`7AAD...C32` yerine yeni bir üst index ID'si verdi. Bu, paket/corpus/yöntem ya da
sonuç kusuru değil, exact image-ID pininin yeniden üretilebilirlik kusurudur.
F2'nin aynı mekanizmaya açık olduğu da fail-closed kabul edildi.

## Tek izinli teknik düzeltme

F1 ve F2 build komutlarına `--provenance=false --sbom=false` eklendi;
`--pull=false`, Dockerfile'lar, Ubuntu tabanı, nfdump paketi, softflowd commit'i,
çalışma profilleri ve container sınırları değişmedi. Her iki imaj bağımsız olarak
iki kez kuruldu ve ardışık ID'ler eşleşti:

- F1: `sha256:84b233d0b347701b9bfddc3627427aefc8968fc28ac3761647cdd3e78add3e37`
- F2: `sha256:e4ddf0dad095dce818dc1849c077e2aced76be6ba30119f1c724e8610b492861`
- `IMAGE_PROBE.json` SHA-256:
  `A15298372A69DA1B02E183441F9ECC5A0AF5038FA09D5E5D5903A296F3FA696E`

Attempt20 hiçbir raw girdisi yeniden kullanılmayacaktır. İzin verilirse tek
relaunch hakkı `attempt21_full_r3_single_revision_relaunch1` ile invocation
1'den başlar; ikinci abort route'u durdurur.

## Bilimsel eşdeğerlik denetimi

`src/validate_full_r3_relaunch1_delta.py`, özgün ve relaunch execution planı,
preregistered planı ve harness'i normalize ederek karşılaştırdı. Yalnız şu
farklara izin verildi: sürümlü run/attempt/input/package kimlikleri, iki stabil
custom image-ID, iki provenance-kapama build flag'i ve attempt20'nin sıfır
invocation provenance'ı. Sonuç 7/7 PASS'tir.

- Delta validator çıktısı SHA-256:
  `695C592470B9D1426B73F894D3063445A458283CE0E5DE2776C9473B1753F354`
- Relaunch execution SHA-256:
  `75148BC47F8BCA90D1CA296501A1C093D8C1C84D42938CEA7EBB37A271675718`
- Relaunch preregistered plan SHA-256:
  `5C77FDAABF1E764E99484D96CB2AD22114D664D4562895591994F25C4505641F`
- Relaunch harness SHA-256:
  `1766275541A4A683459AE719F61FA854BA75B9291B2CC6C8F865D8A5D0F953CF`

Seedler, 12 arm, 144 pool, 576 invocation, 55.296 karar, 3.456 unique pair,
PCAP/corpus byte'ları, generator, analyzer, validator, endpoints, inferential
unit, eşdeğerlik marjı, CP/LOSO kuralları, toleranslar, claim sınırları,
prelaunch smoke ve kaynak tavanları değişmemiştir.

## Yeniden yetkilendirme sınırı

Bu delta kendiliğinden compute yetkisi vermez. Yeni hash manifestine bağlı ayrı
bağımsız koşu öncesi inceleme exact `AUTHORIZE_FULL_COMPUTE` hükmü verirse attempt21
paketlenip başlatılabilir. Başka her hükümde fail-closed durulur. Manuscript,
PDF ve submission package değişmeden kalır.
