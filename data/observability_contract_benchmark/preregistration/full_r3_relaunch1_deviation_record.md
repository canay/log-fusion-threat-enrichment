# Full-r3 relaunch1 teknik sapma kaydı

Date/time: 2026-08-27 19:04 +03:00  


Operation ID: `fw3-observability-contract-full-benchmark-20260826`

Attempt20, ilk doğrulayıcı invocation başlamadan önce F1 custom-image ID kapısında durdu (`0/576`). Kök neden, Docker BuildKit'in provenance/SBOM attestation manifestlerini top-level OCI index'e eklemesi nedeniyle, çalıştırılabilir katmanlar ve config değişmediği hâlde üst image ID'sinin yeniden derlemede değişmesidir. Attempt20 F1 logundaki içerik manifesti `sha256:84b233d0b347701b9bfddc3627427aefc8968fc28ac3761647cdd3e78add3e37`, relaunch için sabitlenen F1 ID'siyle aynıdır; böylece F1 içerik sürekliliği doğrudan korunur.

Tek izinli relaunch için build bayrakları `--pull=false --provenance=false --sbom=false` olarak sabitlenmiştir. Bunlar rootfs, config, entrypoint, image içindeki yazılım veya çalışma zamanı davranışını değiştirmez; yalnız ayrı attestation metadata üretimini kapatır. Değişen custom-image üst manifest ID'leri:

- F1: önceki attestation-bearing ID `sha256:7aad67640d87...c32`; yeni sabit içerik-manifest ID `sha256:84b233d0b347701b9bfddc3627427aefc8968fc28ac3761647cdd3e78add3e37`.
- F2: önceki attestation-bearing kayıtlı ID yerine yeni sabit içerik-manifest ID `sha256:e4ddf0dad095dce818dc1849c077e2aced76be6ba30119f1c724e8610b492861`.

F2 iki ardışık sıcak-cache probe derlemesinde aynı manifesti, aynı config digest'i (`sha256:95ce279b8aa550545c6ea1a202e26b28d7cfdb980e5ef755db92d3dab7e656ca`) ve aynı `SOFTFLOWD_COMMIT=222999df35407b834c8549549e5878875d8ca8f4` değerini verdi. Docker daemon yeniden başlatılmadı/yapılandırılmadı ve builder cache temizlenmedi. Paketleme öncesi ortam kaydı Docker Engine 29.7.2, Buildx v0.36.1, `overlayfs`, containerd socket ve iki beklenen image ID'sini ayrıca sabitler.

Bilimsel tasarım, corpus, generator, analiz, validator, endpoint, eşik, tolerans, tohum, engine arm, run-control ve çıkarım kuralları değişmemiştir. Attempt21 bu rota üzerindeki son denemedir; herhangi bir abort yeni bağımsız inceleme olmadan üçüncü denemeye izin vermez. Manuscript, PDF ve submission paketi bu teknik koşum boyunca donuktur.
