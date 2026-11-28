# Full-Run Analysis Plan r3 — Surface Breadth

Date/time: 2026-08-27 01:12 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

Status: `PREREGISTERED_PENDING_PRE_RUN_REVIEW_AUTHORIZATION`  
Full-compute authority: `false`

## Karar özeti

r2.3.4 hedefli koşu boundary dejenere-liğini kapattı; fakat UDP ailesinde
görülen F1/F2 kayıt-yüzeyi farkı 120/120 çiftte deterministik ve mevcut linkage
kurallarında outcome ayrışması üretmiyor. Bu nedenle eski 30-seed planı iptal
edilir. Yeni r3 planı aynı yapıyı 30 kez çoğaltmak yerine, reuse/clock/NAT ve
export-window çekirdeğini koruyup exporter farkının hangi yönlülük ve kapanış
koşullarında linkage kararına taşındığını sınayacak iki yeni yüzey ailesi ekler.

Bu dosya ve `configs/full_r3_preregistered_plan.json` birlikte ön-kayıttır.
Bağımsız koşu öncesi inceleme açıkça `AUTHORIZE_FULL_COMPUTE` vermeden generator/harness tam koşu
için paketlenmez ve VPS full run başlamaz.

## Tasarım

- 12 seed × 12 arm = 144 bağımsız capture pool.
- Her pool: 24 threat-positive target session + 24 benign/decoy session.
- İki Suricata sürümü × iki traffic exporter/collector zinciri.
- Dört truth-blind kural.
- Beklenen: 288 PCAP, 576 engine invocation, 55.296 karar satırı ve 3.456
  generator-side target trafik çifti.
- `export_active_split` r2.2'de inert kaldığı için confirmatory plandan çıkar.

Korunan çekirdek arm'lar: unique control, reuse gap, displacement, omission,
calibrated/understated clock, üç NAT-provenance durumu ve combined stress.

Çekirdek faktörler de makine-okunur planda sabittir: reuse/active gap
`0.5/0.9/1.1/1.5 s`; calibrated clock `0.1/0.2/0.8/0.9 s` ve bound `1.0 s`;
understated clock dört band `0.05--0.14`, `0.15--0.24`, `0.26--0.45`,
`0.46--0.75 s` ve bound `0.25 s`; displacement `0.15--2.60 s`, binary decoy
presence ve `±0.20 s` offset; omission `1.0`; combined crop
`0.25/0.50/0.75/1.0`. NAT mapping validity session'a göre `[-5,+15] s`;
fresh içerik doğru, known-stale içerik correct/wrong-collision, false-fresh
wrong-collision'dır. Public feed yalnız `FRESH_ATTESTED/KNOWN_INCOMPLETE`
gösterir; private correctness generator truth olarak saklanır ve yönteme
verilmez. Her pool'da 2--5 incomplete draw ve her iki private incomplete
stratum zorunludur.

Yeni breadth arm'ları:

1. `sessionization_udp_directionality_surface`: aynı threat taşıyan forward
   paketlerden sonra reverse-tail gecikmesi `none`, `subthreshold`,
   `threshold_crossing`, `suprathreshold` olmak üzere dört seviyede çaprazlanır.
2. `sessionization_tcp_termination_surface`: `fin_forward_last`,
   `fin_reverse_tail`, `rst_reverse_tail`, `eof_without_fin` seviyeleri.

Her seviyede seed başına altı, toplam 72 benzersiz target trafik çifti vardır.
Seviye ayrımı çıktı görüldükten sonra değiştirilemez. Generator nonce'ı hiçbir
candidate, threshold veya public contract girdisine sızamaz.

## Dondurulan exporter/engine profilleri

- T1/T2/F1/F2 image-ID'leri makine-okunur planda sabittir; rebuild edilen imaj
  aynı ID'yi üretmezse run başlamaz.
- F1 sessionization surface: nfpcapd active=1 s, inactive=60 s, nfdump window
  60 s.
- F2: softflowd `maxlife=1`, IPFIX v10, millisecond timestamp.
- F1/F2 farkı ürün üstünlüğü değildir; yalnız bu iki isimli konfigürasyon
  arasındaki koşullu ölçüm farkıdır.

## Birincil endpoint'ler

Her arm × rule × engine surface için eksiksiz exact-count tabloları:

1. `unsafe_acceptance_all`;
2. `correct_singleton_coverage_resolvable`;
3. `unsafe_among_accepted`;
4. benzersiz trafik çifti düzeyinde `record_surface_divergence`;
5. benzersiz trafik çifti düzeyinde `outcome_divergence`.

Kayıt-yüzeyi karşılaştırması count, mixed flag, interval distance, start epoch
ve end epoch alanlarını kullanır; sayısal eşitlik `rel_tol=0.0`,
`abs_tol=0.001 s` ile dondurulur. Outcome tabloları expanded satırı inferans
birimi saymaz.

## İnferans birimi ve belirsizlik

Birincil birim benzersiz generator-side target trafik çiftidir. Threat-engine
ve rule genişlemeleri aynı çifte ait repeated measurement'tır. Seed,
generator nuisance cluster'ıdır.

- Bütün sonuçlar önce exact numerator/denominator ile verilir.
- Non-deterministic endpoint'ler için 10.000 tekrarlı seed-cluster bootstrap
  aralığı yalnız betimsel olarak raporlanır; 12 cluster confirmatory bootstrap
  iddiası için sınırlıdır. Confirmatory ağırlık exact counts ve exact
  Clopper--Pearson bound'larındadır.
- Deterministik control hücrelerine p-değeri verilmez.
- Sıfır outcome ayrışması için eşdeğerlik marjı önceden 0,05'tir. Tek yönlü
  %95 Clopper--Pearson üst sınırı benzersiz çift düzeyinde hesaplanır.
- Eşdeğerlik dili ancak hem tüm veri üst sınırı hem de 12 leave-one-seed-out
  üst sınırının her biri 0,05'in altındaysa kullanılabilir.
- Her surface level'da 72 çift vardır: sıfır olayda üst sınır 0,040754;
  bir seed çıkarılıp 66 çift kaldığında 0,044375. Böylece seed sayısı,
  ön-kayıtlı marjı gerçekten sınayabilecek minimum breadth-balanced düzeydedir.

Equivalence dili yalnız tek bir ön-kayıtlı surface level için kullanılabilir.
Bir level'da tek outcome-divergent çift bile oluşursa exact üst sınır n=72 için
0,064199, leave-one-seed-out n=66 için 0,069870 olur ve %5 marjı kapanmaz.
Outcome görüldükten sonra margin, level granularity, pooling scope veya
inferential unit değiştirilemez.

İki veya daha fazla level'ı kapsayan equivalence cümlesi bu tasarımla yasaktır.
İki level için Bonferroni + leave-one-seed-out sıfır-olay üst sınırı bile
0,054359'dur ve %5'i kapatmaz. Dolayısıyla “bütün surface'lerde fark yok” veya
“exporterlar eşdeğer” sonucu önsel olarak izin dışıdır. %5 marjı konvansiyonel
bir design margin'dir; operasyonel risk modelinden türetilmemiştir ve safety
garantisi değildir.

`0/55.296` veya `0/2.304` gibi expanded-row oranları inferans olarak yazılamaz.

## Gate'ler

Tam koşudan önce birlikte PASS zorunludur:

1. bağımsız koşu öncesi incelemenin `AUTHORIZE_FULL_COMPUTE` hükmü;
2. generator determinism, dual-SID/protocol, factor-balance ve leakage self-test;
3. bütün source/config/rule/harness hash'lerinin invocation 1'den önce donması;
4. numeric comparison audit: örtük relative tolerance sıfır;
5. dört image-ID'nin planla birebir eşleşmesi;
6. VPS'de en az 10 GiB boş alan, image-inclusive floor ve cgroup peak kaydı;
7. 576/576 single-revision invocation, zero substitution;
8. 55.296/55.296 decision; primary ve bağımsız validator PASS;
9. bağımsız record-selection ve endpoint/dose recomputation;
10. manuscript integration'dan önce yeni bağımsız kanıt incelemesi.

## Run-control ve kaynak bütçesi

r2.3.4 ölçümü 25 pool için 13.808.033 byte input, 5.010.981 byte raw output,
1.404.808 KiB image acquisition ve 152,321 s wall time kaydetti. 144 pool'a
lineer ölçeklenmiş input+raw 108.397.521 byte; iki çalışma kopyası + 5 GiB
taban formülü 5.585.504.162 byte verir. Launch eşiği bunun üstünde, tam 10 GiB
(10.737.418.240 byte) olarak dondurulur. Ölçülen lineer wall estimate 877,369
s; fakat heterojen yeni PCAP'lar için per-invocation timeout 600 s, bütün run
ceiling 10.800 s'dir.

Herhangi bir invocation 600 s'yi, toplam run 10.800 s'yi aşarsa veya disk,
cgroup peak, heartbeat, image-ID ya da provenance gate'i bozulursa attempt
abort edilir ve aynen korunur. Partial raw hiçbir koşulda splice/reuse edilmez.
Kök neden düzeltildikten sonra yalnız bir kez, invocation 1'den başlayarak ve
yeni hash bundle çıkarılarak relaunch yapılabilir; iki attempt da provenance'da
açıklanır. İkinci abort rotayı durdurur ve kullanıcı/bağımsız inceleme yeniden karar verir.

Herhangi bir gate fail olursa hücre atılmaz, eski raw ile ikame yapılmaz ve
tam koşu manuscript evidence sayılmaz.

## Claim sınırı

- Yeni matcher, theorem, certain-answer, watermark veya standart alanı iddiası
  yoktur.
- Operasyonel prevalans, gerçek saldırı oranı, ürün/sürüm üstünlüğü yoktur.
- F1/F2 etkisi yalnız kayıtlı konfigürasyon ve scenario family için geçerlidir.
- Surface divergence, kendiliğinden linkage-safety divergence değildir.
- Zero divergence, kayıtlı üst-sınır kapanmadan equivalence değildir.
- Generator constants, straddle sayıları ve forced controls bulgu değildir.
- r2.3.4 ve bu plan, full run bağımsız gate'leri kapanana kadar manuscript
  evidence değildir.

## Falsifiable tam-koşu farkı

> Aynı packet-owner truth ve sabit contract altında, exporterların directional
> record-closure yüzeyi değiştiğinde güvenli/unsafe/unresolved linkage kararının
> hangi reverse-tail ve TCP termination koşullarında değişmeden kaldığı veya
> ayrıştığı; benzersiz trafik çifti düzeyinde, ön-kayıtlı eşdeğerlik sınırıyla
> ölçülebilir.

Bu fark yalnız measurement katkısıdır. İki yeni breadth ailesi de yalnız
generator kuralını tekrarlıyor veya hiçbir kayıt-yüzeyi varyasyonu üretmiyorsa
sessionization katkısı düşürülür; NAT/clock/reuse/export-window çekirdeği ayrı
exact-count benchmark olarak değerlendirilir.
