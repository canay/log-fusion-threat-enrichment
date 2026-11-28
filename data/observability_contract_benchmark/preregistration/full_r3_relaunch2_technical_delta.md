# Full-r3 Relaunch 2 Teknik Delta

Date/time: 2026-08-28 01:58 +03:00  


Operation ID: `fw3-quota-interruption-recovery-relaunch2-20260828`

## Fail-closed olay ve yeniden başlama sınırı

`attempt21_full_r3_single_revision_relaunch1`, 12/576 confirmatory invocation
tamamlandıktan sonra `20260902/unique_control/T1` biriminde exit code `97` ile
durdu. İlgili Suricata container'ı exit code `0` üretmiş ve EVE çıktısı yazmıştı;
ancak systemd Docker cgroup scope'u harness son örneğini almadan kaybolduğu için
`memory.peak` sıfır kaldı. Harness bunu bilimsel sonuç başarısı saymadı ve
fail-closed abort etti.

- `terminal_status.json` SHA-256:
  `EA48D7C0402D5F7A8915747D346AF17A46F3E2B5132FDF1F155F9119DE2E3E55`
- `heartbeat.json` SHA-256:
  `C7D5CB9C1DECED409206B2CB9742044B7DCA30CEE4FE1B2879E563FA303722C0`
- Korunan failure-evidence arşivi SHA-256:
  `BCBE773D4FE92F9490F5D72FC44F7BC3B35F62F7896338E0C6743D14DF29F1D2`

Attempt21'in 12 tamamlanmış invocation'ı, başarısız birim partial'ı veya başka raw
dosyası Attempt22'ye aktarılmayacaktır.
`attempt22_full_r3_single_revision_relaunch2` invocation 1'den, yeni attempt
dizininde ve `REFUSE_EXISTING_FULL_R3_ATTEMPT` kapısıyla başlar. Bu, ikinci ve son
istisnai relaunch'tır; yeni abort
route'u kapatır.

## Kök neden ve tek izinli teknik düzeltme

Sorun Suricata'nın bilimsel çıktısında değil, container yaşam döngüsü ile cgroup-v2
telemetri dosyasının yaşam süresi arasındaki yarıştadır. T1/T2 ve bunların
prelaunch smoke profilleri şu output-neutral shell wrapper üzerinden çalıştırılır:

```text
suricata "$@"; rc=$?; sleep 0.5; exit "$rc"
```

Wrapper Suricata argümanlarını ve exit code'unu aynen korur; yalnız container'ı
Suricata çıkışından sonra 0.5 saniye canlı tutar. F1/F2 komutları, container
sınırları, image ID'leri, corpus, rule, generator, seedler, armlar, endpoint'ler,
toleranslar ve inferential kurallar değişmemiştir.

## Hedefli non-confirmatory probe

`probe_cgroup_tail_hold_v3.sh` SHA-256
`B8DF28EDB39007A5E5A86F915EDFFD22C2D0C1AAEC92B150837541610A36B620`
ile T1/T2 × current/tail-hold × 30 olmak üzere 120 non-confirmatory invocation
çalıştırıldı. Sonuçlar manuscript evidence değildir ve raw reuse'a uygun değildir.

- `REPORT.json` PASS; SHA-256:
  `796CD1EECBB20D903463B12EC3D183C7E9CD01CBF79D14FFCA87DDCF037611A0`
- `EQUIVALENCE.json` SHA-256:
  `4AD1C3DB562330867DA1205B3433D92DE4913CEDDF731B60DFC3794B03D2A898`
- Tail-hold T1: 30/30 nonzero ve 30/30 plausible peak; minimum 45,789,184 bayt.
- Tail-hold T2: 30/30 nonzero ve 30/30 plausible peak; minimum 45,199,360 bayt.
- Stable analyzer surface, alert sırası, event-type sayıları, required-field
  completeness ve flow-ID cardinality 60/60 eşleşti.
- Tam tüketilen EVE byte/JSON eşitliği 0/60'tır; bu fark process-variant Suricata
  `flow_id` değerlerinden gelir. Stable analyzer yüzeyi bu alanı değer eşitliğiyle
  karşılaştırmaz; yalnız presence/uniqueness/cardinality kontrol eder.

## Kapalı-dünya delta doğrulaması

Harness, SHA-256
`1766275541A4A683459AE719F61FA854BA75B9291B2CC6C8F865D8A5D0F953CF`
ile dondurulmuş relaunch1 kaynağından occurrence-count kontrollü
`prepare_full_r3_relaunch2_harness.py` ile üretildi. Relaunch2 harness SHA-256:
`424249D841D8A290DD54AD915B3229FBBB0BA7CE11B08B12198AA6D6F4938257`.
Git Bash `bash -n` sonucu exit code `0`'dır.

`validate_full_r3_relaunch2_delta.py`, relaunch2 execution/plan/harness'i
relaunch1'e ters-normalize ederek byte/dict eşitliğini, Attempt21 terminal ve
arşiv bağlarını, v3 probe eşdeğerliğini, tam iki
tail-hold noktasını ve bilimsel boyutların değişmezliğini denetledi. Sonuç 17/17
PASS'tir.

- Execution config SHA-256:
  `912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0`
- Preregistered plan SHA-256:
  `43D9AB37DDE7914A2C58CA4A2EFADDF9BBF9CC411FDFF456DDD02CB3EE99D138`
- Delta validator SHA-256:
  `4E4E944122E604FF93111FE6DCE063E901CEA9F28F562895F88C8C7F7DC30FA2`
- Delta validator çıktısı SHA-256:
  `C3D0E20707807BE7FDDD1A97BB9C023A814AEE8FC87D4F79C3CB9C60F4E7483D`

## Koşu koşulları ve iddia sınırı

Bu teknik delta kendi başına koşu başlatmaz. Relaunch1 manifestine bağlı kayıtlar ve çıktılar
relaunch2 için yeniden kullanılmaz. Relaunch2 iki koşul birlikte sağlanırsa başlar: yeni manifest altında
araç, web ve oturum kalıcılığı kapalı yürütülen bağımsız koşu öncesi incelemenin olumlu sonucu ve teknik
doğrulamaların başarıyla geçmesi. Başka her durumda koşu başlatılmaz; makale metni, PDF ve gönderim paketi bu deltayla değişmez.
[Açık kopya: bu paragraftaki iç onay belirteçleri ve araç adları çıkarıldı.]



