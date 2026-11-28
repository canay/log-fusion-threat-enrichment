# Full r3 Resource and Abort Derivation

Date/time: 2026-08-27 01:38 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

## Ölçülen r2.3.4 tabanı

- Pool: 25.
- Input: 13.808.033 byte; pool başına 552.321,32 byte.
- Raw output: 5.010.981 byte; pool başına 200.439,24 byte.
- Image acquisition toplam tüketim kaydı: 1.404.808 KiB.
- Max cgroup memory peak: 170.528.768 byte.
- Wall time: 152,321054 s.

## r3 türetimi

- 144 pool lineer input+raw: `(13.808.033 + 5.010.981) / 25 × 144 =
  108.397.520,64` byte.
- Image-inclusive çalışma tabanı: `ceil(2 × 108.397.520,64 + 5 GiB) =
  5.585.504.162` byte.
- Operasyonel launch floor: 10 GiB = 10.737.418.240 byte; türetilmiş tabanın
  yaklaşık 1,92 katıdır.
- Lineer wall estimate: `152,321054 × 144 / 25 = 877,369274 s`.
- Per-invocation timeout: 600 s.
- Total wall-clock ceiling: 10.800 s (3 saat), lineer estimate'in yaklaşık
  12,3 katı.
- Container limit: 2 CPU, 4 GiB; ölçülen peak'in yaklaşık 25,2 katı.

## B4 floor uzlaştırması

Date/time: 2026-08-27 17:48 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

Hedefli r2.3.4 gate'i, o aşamadaki tasarımdan bağımsız muhafazakâr `10×`
çarpanıyla `2 × (13.808.033 + 5.010.981) × 10 + 5 GiB =
5.745.089.400` byte floor kaydetmiştir. r3'e özgü türetim ise gerçek pool oranını
`144/25` kullanır ve `5.585.504.162` byte verir. Bunlar aynı formülün iki farklı
ölçek varsayımıdır; birbirinin yerine geçirilmez. Launch kapısı her iki türetimi
de aşan sabit `10.737.418.240` byte (10 GiB) eşiğidir. Bu nedenle prelaunch
kontrolü `available_bytes >= max(5.745.089.400, 5.585.504.162,
10.737.418.240)` uygular; etkin floor 10 GiB'dir.

## Abort/relaunch

Invocation timeout, total ceiling, 10 GiB floor, cgroup/resource, heartbeat,
image-ID veya provenance gate'lerinden herhangi biri fail olursa run durur.
Attempt korunur; partial raw splice, merge, substitution veya reuse yasaktır.
Kök neden düzeltmesi sonrası en fazla bir yeni hash bundle ile invocation 1'den
tam relaunch yapılabilir. İkinci abort otomatik üçüncü deneme açmaz.

Bu türetim feasibility içindir; manuscript finding değildir.
