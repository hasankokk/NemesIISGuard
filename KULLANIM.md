# NemesIISGuard kullanım kılavuzu

Tek dosyalık, bağımlılıksız bir Windows aracı: `NemesIISGuard.exe`. Sunucuda CVE-2026-142748 (NemesIIS) için yama durumunu denetler, saldırı izi arar, düzeltme adımlarını uygular ve sürekli gözetim yapar.

- **Gereksinim:** Windows Server 2012 veya üstü (.NET Framework 4.5+, sunucularda zaten var). Kurulum gerekmez.
- **Bu derlemenin SHA-256 özeti:** `5cb8d5118dde16e1398cd1a20b32b4a3f1db570238a668e4df7094b2de5f94c6`
- **Yama ve gösterge verisi:** 10 Aralık 2026, 22:30 UTC itibarıyla.

> [!IMPORTANT]
> **Sunucu, Microsoft'un CVE-2026-105519 güncellemesini alana kadar güncellemeye devam edin.**
> 8 Aralık 2026 .NET Framework güncellemesi NemesIIS'i (CVE-2026-142748) kapatır, ama gereken son güncelleme o değildir. CVE-2026-105519 ayrı bir IIS açığıdır, o da istismar ediliyor ve Microsoft bunu 10 Aralık 2026'da yayımladığı bant dışı güncellemeyle kapattı. Üçüncüsü olan CVE-2026-145705 ("iis2bleed", HTTP.sys) ise Aralık 2026 Windows toplu güncellemesiyle kapanır.
>
> Sunucu ancak Windows Update'te bekleyen güncelleme kalmadığında tamamdır: kurun, yeniden başlatın, tekrar denetleyin ve CVE-2026-105519 güncellemesi kurulana kadar yineleyin. Windows sürümünüze ait KB numarasını [Microsoft Güvenlik Güncelleştirme Kılavuzu](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)'ndan doğrulayın.
>
> **Bu araç yalnızca NemesIIS düzeltmesini doğrular.** `YAMALI` sonucu CVE-2026-105519 ve CVE-2026-145705 hakkında bir şey söylemez. Bekleyenleri görmek için `.\NemesIISGuard.exe scan --check-updates`, kurmak için `.\NemesIISGuard.exe fix --patch-all --reboot` çalıştırın; her yeniden başlatmadan sonra tekrarlayın.

## Hızlı başlangıç

1. `NemesIISGuard.exe` dosyasını sunucuya kopyalayın.
2. Çift tıklayın (yönetici onayı ister) veya yönetici komut satırından çalıştırın:

```powershell
.\NemesIISGuard.exe
```

3. Çıktının başındaki iki satıra bakın:
   - **YAMA DURUMU:** yamalı / zafiyetli / yeniden başlatma bekliyor / düzeltme yok / etkilenmez
   - **SALDIRI İZİ:** gösterge yok / incelenmeli / şüpheli / ele geçirilme belirtisi
4. Sondaki **YAPILMASI GEREKENLER** listesi o sunucuya özel adımları verir.

Tarama salt okunurdur; sunucuda hiçbir şeyi değiştirmez.

## Tarama neyi denetler

| Alan | Denetim |
|---|---|
| Yama | Diskteki her `System.Web.dll` kopyasının sürümü (Framework klasörleri ve GAC), kurulu KB'ler, bekleyen yeniden başlatma, çalışan `w3wp` süreçlerinde hâlâ yüklü eski sürüm |
| Yapı | IIS siteleri ve uygulama havuzları, havuz kimliği, sabit `machineKey` kullanan uygulamalar, eski yol işleme durumu, Exchange / SharePoint / WSUS / RD Web varlığı |
| Loglar | IIS ve HTTPERR loglarında istismar isteği kalıpları, bilinen web shell adlarına istek, bilinen saldırgan adresleri |
| Dosyalar | Geçici klasörlerde komut çıktı dosyaları ve bilinen araçlar, web köklerinde web shell adları ve yeni betikler, `Temporary ASP.NET Files` içinde derleme kalıntısı, bilinen zararlı dosya özetleri |
| Kalıcılık | Zamanlanmış görevler, Run kayıtları, başlangıç klasörleri, yeni hizmetler, Defender dışlamaları, `svc_iis*` hesapları, yönetici grubu üyeleri |
| Çalışma anı | `w3wp.exe` alt süreçleri, bilinen zararlı süreç adları, bilinen komuta-kontrol adreslerine etkin bağlantı |

## Düzeltme

Düzeltme işlemleri yönetici yetkisi ister, önce ne yapacağını listeler ve `EVET` yazmanızı bekler (`--yes` ile onaysız).

```powershell
.\NemesIISGuard.exe fix --patch-all --reboot
```

| Seçenek | Ne yapar | Geri alınır mı |
|---|---|---|
| `--patch` | Bekleyen .NET Framework güvenlik güncellemelerini Windows Update üzerinden kurar | Güncelleme kaldırılarak |
| `--patch-all` | Bekleyen tüm güvenlik güncellemelerini kurar (iis2bleed ve bant dışı güncelleme dâhil) | Güncelleme kaldırılarak |
| `--reboot` | Gerekiyorsa 60 saniye sonra yeniden başlatır | `shutdown /a` ile iptal |
| `--mitigate` | IIS İstek Filtreleme'ye üç engel dizisi ekler (`aspnet_webadmin`, `winsxs`, `/...`); önce IIS yapılandırma yedeği alır | `--unmitigate` |
| `--block-iocs` | Bilinen saldırgan adreslerini Windows Güvenlik Duvarı'nda engeller | `--unblock-iocs` |
| `--quarantine` | Kesin eşleşen dosyaları `%ProgramData%\NemesIISGuard\quarantine` altına taşır, özetleriyle listeler | Dosyayı geri taşıyarak |
| `--rotate-keys` | Otomatik üretilen ASP.NET anahtarlarını siler, uygulama havuzlarını geri dönüştürür | Hayır (yeni anahtar üretilir) |

**Önerilen sıra:**

```powershell
.\NemesIISGuard.exe fix --mitigate --block-iocs
```

```powershell
.\NemesIISGuard.exe fix --patch-all --reboot
```

Yeniden başlatmadan sonra:

```powershell
.\NemesIISGuard.exe fix --rotate-keys
```

`--rotate-keys`, sunucu "YAMALI" durumda değilse çalışmayı reddeder; yamadan önce döndürülen anahtar aynı yolla yeniden çalınabilir. Anahtar döndürme etkin oturumları sonlandırır.

Sabit `machineKey` kullanan uygulamalar için araç anahtarı kendisi değiştirmez (çiftlikteki tüm sunucularda aynı anda değişmesi gerekir). Yeni anahtar üretmek için:

```powershell
.\NemesIISGuard.exe genkey
```

## Sürekli gözetim

Zamanlanmış görev (önerilen):

```powershell
.\NemesIISGuard.exe install-task --interval 30
```

Araç kendini `Program Files\NemesIISGuard` altına kopyalar ve 30 dakikada bir SYSTEM olarak tarama yapar. Sonuçlar:
- `%ProgramData%\NemesIISGuard\reports\<SUNUCU>_latest.json` ve `.txt`
- Windows **Application** olay günlüğü, kaynak `NemesIISGuard`: **1000** bilgi, **1001** uyarı (zafiyetli veya şüpheli), **1002** ele geçirilme belirtisi. İzleme veya RMM aracınızı bu olay kimliklerine bağlayabilirsiniz.

Kaldırmak için `remove-task`. Açık bir pencerede canlı izlemek için `watch --interval 15`.

## Çok sunuculu kullanım

Her sunucu raporunu ortak bir paylaşıma yazsın:

```powershell
.\NemesIISGuard.exe scan --quiet --out \\dosyasunucu\nemesiis
```

Sonra herhangi bir makineden tek tablo:

```powershell
.\NemesIISGuard.exe summary \\dosyasunucu\nemesiis
```

Bu komut konsola özet basar ve klasöre `ozet.html` ile `ozet.csv` yazar. Çıkış kodu en kötü durumu verir (0 temiz, 1 dikkat, 2 kötü).

Uzaktan çalıştırma için RMM aracınızı, GPO başlangıç betiğini veya PowerShell uzaktan erişimini kullanabilirsiniz. Araç etkileşimsiz oturumda yönetici onayı istemez; SYSTEM veya yönetici olarak başlatılması yeterlidir. Rapor paylaşımına yazma izni verin ama okuma iznini kısıtlayın: raporlar sunucu yapılandırması ve bulgu ayrıntısı içerir.

## Çıkış kodları

| Kod | Anlam |
|---|---|
| 0 | Yamalı veya etkilenmez, bilinen gösterge yok |
| 1 | Zafiyetli (yama eksik) |
| 2 | Bu sürüm için düzeltme yok veya doğrulanamadı |
| 3 | Durum belirlenemedi (genellikle yönetici olarak çalıştırılmadı) |
| 4 | Yama kurulu ama yeniden başlatma bekliyor |
| 10 | Ele geçirilme belirtisi (kritik gösterge) |
| 11 | Şüpheli bulgu (yüksek gösterge) |

## Diğer seçenekler

| Seçenek | Açıklama |
|---|---|
| `--since YYYY-AA-GG` | İz arama başlangıcı (varsayılan 2026-12-01) |
| `--check-updates` | Windows Update'te bekleyen ilgili güncellemeleri listeler |
| `--logs`, `--webroot`, `--temp KLASOR` | Ek log klasörü, web kökü veya geçici klasör |
| `--apphost DOSYA` | Başka sunucudan alınmış `applicationHost.config` dosyasını çevrimdışı inceler |
| `--json` | Raporu JSON olarak standart çıktıya basar |
| `--ascii` | Türkçe karakterleri sadeleştirir (eski konsollar için) |
| `--no-save`, `--no-logs`, `--no-elevate`, `--quiet` | Rapor kaydetme, log avı, yönetici isteği, konsol çıktısı kapatılır |

## Sınırlar ve dürüst notlar

- **Neler sınandı:** Tarama, log avı, dosya ve web shell denetimleri, IIS yapılandırma ayrıştırması, filo özeti, anahtar üretimi ve Windows Update sorgusu bu makinede zararsız test verileriyle çalıştırıldı ve doğru sonuç verdi.
- **Neler sınanmadı:** `fix` işlemleri (güncelleme kurma, İstek Filtreleme, anahtar döndürme, karantina, güvenlik duvarı), zamanlanmış görev kurulumu ve yönetici yetkisi isteyen denetimler gerçek bir IIS sunucusunda çalıştırılmadı; geliştirme makinesinde IIS yok. **Üretimden önce bir test sunucusunda deneyin.**
- `--mitigate` doğrulanmış bir geçici çözüm değildir. Bilinen istismar isteğindeki sabit yol parçalarını reddeden ek bir katmandır; Microsoft önermedi, varyantları kaçırabilir, yamanın yerini tutmaz.
- "Gösterge bulunmadı" sonucu temiz olduğunu kanıtlamaz. Bellekte çalışan yükler ve bilinmeyen dosya adları yakalanmaz. Kritik bulguda adli inceleme gerekir.
- Sıkıştırılmış loglar (`.zip`, `.gz`) taranmaz; açıp `--logs` ile verin.
- Dosya imzasızdır. İnternetten indirilirse SmartScreen uyarabilir; içindeki gösterge dizgileri nedeniyle bazı güvenlik yazılımları şüphelenebilir.
- Göstergeler hızla eskir. Güncellemek için `src\Ioc.cs` dosyasını düzenleyip yeniden derleyin.

## Kaynaktan derleme

Ek araç gerekmez; Windows ile gelen derleyici kullanılır:

```powershell
.\build.cmd
```

Kaynak dosyalar `src\` altındadır: `Program.cs` (komut satırı ve çıktı), `Scan.cs` (yama ve yapı), `Hunt.cs` (iz arama), `Fix.cs` (düzeltme ve gözetim), `Ioc.cs` (göstergeler ve KB listesi), `Models.cs` (rapor yapısı). Her derleme farklı bir özet üretir.
