# Numeric Comparison Register — r2.3.4 Amendment 1

Date/time: 2026-08-27 01:07 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

## Kural

Epoch büyüklüğündeki veya süre niteliğindeki iki sayıyı eşit/yakın sayan her
`math.isclose` çağrısı `rel_tol=0.0` ve açık bir `abs_tol` taşır. Doğrudan
sıralama ve aralık üyeliği kontrolleri göreli tolerans kullanmaz. Bu kayıt,
primary analyzer, bağımsız validator, endpoint/dose yeniden hesabı ve hedefli
gate'i kapsar.

## `math.isclose` envanteri

| Yol / satır | Operand sınıfı | Amaç | `rel_tol` | `abs_tol` | Hüküm |
|---|---|---|---:|---:|---|
| `src/analyze_dry_run.py:315` | küçük süre uzaklığı | nearest-time eşit-minimum bağı | 0 | 1e-9 s | PASS |
| `src/validate_dry_run_independent.py:75` | küçük süre uzaklığı | bağımsız nearest-time bağı | 0 | 1e-9 s | PASS |
| `src/validate_dry_run_independent.py:228` | küçük süre uzaklığı | analyzer–validator ölçüm eşitliği | 0 | 1e-12 s | PASS |
| `src/validate_dry_run_independent.py:239` | yaklaşık 1.6e9 s epoch | başlangıç epoch eşitliği | 0 | 1e-12 s | PASS |
| `src/validate_dry_run_independent.py:250` | yaklaşık 1.6e9 s epoch | bitiş epoch eşitliği | 0 | 1e-12 s | PASS |
| `src/evaluate_targeted_r23_gate.py:60` | süre ve yaklaşık 1.6e9 s epoch | F1/F2 kayıt-yüzeyi farkı | 0 | 0.001 s | PASS |

Makinece üretilmiş `NUMERIC_ISCLOSE_AUDIT.json` altı çağrının altısını da
doğruladı; örtük göreli tolerans kalmadı.

## Doğrudan zaman/sayı karşılaştırmaları

| Yol / bölge | Karşılaştırma | Sayı sınıfı | Tolerans semantiği | Hüküm |
|---|---|---|---|---|
| Analyzer `reconcile_records` | kayıt başlangıç/bitişine paket zamanı üyeliği | epoch | açık ±0.002 s ölçüm payı; doğrudan `<=` | PASS |
| Analyzer `interval_distance` | olay zamanı başlangıçtan önce / bitişten sonra | epoch | doğrudan `<`/`>`; fark sonra çıkarılır | PASS |
| Analyzer `map_tuple` | NAT geçerlilik aralığı | epoch | kapalı aralık, doğrudan `<=` | PASS |
| Analyzer `public_fresh` | dosya penceresi ± beyanlı clock bound | epoch | beyanlı sınır, doğrudan `<=` | PASS |
| Analyzer `candidate_records` | aralık uzaklığı ≤ kural toleransı | küçük süre | kural toleransı 0.25 s veya contract bound | PASS |
| Analyzer `is_resolvable` | gerçek marker uzaklığı ≤ 0.25 s | küçük süre | sabit tasarım eşiği | PASS |
| Analyzer `straddle_report` | gerçekleşen doz `<`/`>` tasarım eşiği | küçük süre | eşit değer iki tarafa da yazılmaz | PASS |
| Bağımsız `distance` | analyzer'dan ayrı interval-distance hesabı | epoch | doğrudan `<`/`>`; fark sonra çıkarılır | PASS |
| Bağımsız `mapped_tuple` / `fresh` | NAT ve export-window aralığı | epoch | kapalı aralık, doğrudan `<=` | PASS |
| Bağımsız `classify` / `resolvable` | uzaklık ≤ contract/rule toleransı | küçük süre | 0.25 s veya contract bound | PASS |
| Bağımsız endpoint ve dose hesabı | yeniden hesaplanan oran tuple'ı `!=` | [0,1] oranı | aynı tamsayı sayımlarından deterministik exact kontrol | PASS |
| Bağımsız threshold doğrulama | her iki taraf oranı ≥0.25 | [0,1] oranı | ön-kayıtlı admission eşiği | PASS |
| Gate distinct-distance sayımı | `round(distance, 6)` ile küme | küçük süre | yalnız çeşitlilik admission sayacı; inferans değil | PASS |
| Gate varyans ve minimum-sayı kontrolleri | `>0`, `>=3`, `>=40` | oran/sayı | açık admission eşiği | PASS |

## Düzeltmenin etkisi

Ön-kayıtlı analyzer/validator kaynakları ayrı dizinde, özgün hash'leriyle
korundu. Amendment 1 ile yalnız `math.isclose` çağrılarına açık
`rel_tol=0.0` eklendi; gate'teki veri-tipi kusuru ayrıca düzeltildi. Aynı 150
ham dosya üzerinde sıfırdan yeniden çalıştırılan sekiz kritik çıktı
byte-for-byte aynı kaldı:

- 9.600 karar satırı;
- endpoint ve dose-endpoint özetleri;
- threshold straddle ve permutation-null;
- F2 transport raporu;
- primary ve bağımsız validation raporları.

Bu nedenle kusur mevcut bilimsel sayıları değiştirmedi; buna rağmen gelecekteki
tam koşu yalnız bu auditli kaynaklar hash ile dondurulduktan sonra yapılabilir.

