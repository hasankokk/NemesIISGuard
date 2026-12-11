# NemesIIS (CVE-2026-142748) durum raporu

**Rapor zamanı:** 11 Aralık 2026, 02:13 TSİ (10 Aralık 2026, 23:13 UTC)
**Verilerin alındığı aralık:** 10 Aralık 2026, 22:31 – 22:55 UTC (11 Aralık 01:31 – 01:55 TSİ)
**En yeni veri noktası:** Huntress, 10 Aralık 21:16 UTC sayımı

Bu olay saat saat değişiyor. Aşağıdaki her bilginin yanında kaynağı ve kaynağın son güncelleme saati var; bu saatlerden sonrası için kaynakları yeniden kontrol edin.

## 1. Özet

1. **Tek gerçek çözüm yama ve yeniden başlatmadır.** Microsoft 8 Aralık 2026'da .NET Framework güvenlik güncellemesini yayımladı. Güncelleme çoğu sürümde Windows toplu güncellemesinden **ayrı** gelir; yalnızca toplu güncellemeyi kuran sunucu açık kalır. Yeniden başlatılmayan sunucu da açık kalır.
2. **Saldırı kimlik doğrulaması istemez ve tek bir HTTP isteğidir.** IIS üzerinde klasik ASP.NET (.NET Framework 3.5 ve 4.6.2 – 4.8.1) etkin olan, varsayılan ayarlardaki her sunucu etkilenir. ASP.NET Core ve .NET 5+ etkilenmez.
3. **Etkin ve yaygın biçimde istismar ediliyor.** İlk istismar 9 Aralık 08:56 UTC'de görüldü. Huntress yalnızca kendi müşterilerinde 10 Aralık 21:16 UTC itibarıyla 3.247 sunucuda etkinlik saydı. CISA zafiyeti 9 Aralık'ta KEV kataloğuna ekledi.
4. **Yama, önceden girmiş saldırganı çıkarmaz.** Saldırganlar ASP.NET `machineKey` değerlerini çalıyor; çalınan anahtar yamadan sonra da çalışır. Yamadan sonra anahtarları döndürmek ve sunucuda iz aramak gerekir.
5. **Windows Server 2012 ve 2012 R2 için yama yok.** Bu sunucular yalıtılmalı veya taşınmalı.
6. **İki ek güncelleme daha gerekli:** CVE-2026-145705 ("iis2bleed", Aralık Windows toplu güncellemesi) ve CVE-2026-105519 (10 Aralık'ta yayımlanan bant dışı güncelleme).

## 2. Kaynaklar ve veri saatleri

| Kaynak | Yayın / son güncelleme | Ne için kullanıldı |
|---|---|---|
| [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) | Son güncelleme 10 Ara 21:27 UTC (Güncelleme 6); sayım 21:16 UTC | Etkilenen sunucu sayıları, saldırı sonrası davranış, izler |
| [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) | Güncelleme 7, 10 Ara 17:34 UTC | Komut kalıpları, ilk istismar saati, dosya ve ağ izleri |
| [Blackpoint Cyber](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/) | Güncelleme 3, 10 Ara 19:30 UTC | machineKey hırsızlığı, kaynak IP listesi |
| [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) | 10 Ara (damga 18:00 UTC; doğrulayamadım) | Sızma zinciri, araçlar, maruziyet ölçeği |
| [CISA uyarısı](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching) | 10 Ara 2026 | Resmî eylem listesi |
| [Tenable SSS](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) | 9 Ara; 10 Ara güncellemeleri | Zaman çizelgesi, ilişkili CVE'ler, sabit sürümler |
| [Picus](https://www.picussecurity.com/resource/blog/cve-2026-142748-nemesiis-asp-net-unauthenticated-rce-explained) | Güncelleme 10 Ara | Kök neden, KB tablosu, WAF imzaları |
| [Acronis](https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/) | Son güncelleme 10 Ara | Saldırı dalgaları, kalıcılık izleri |
| [Aikido](https://www.aikido.dev/blog/nemesiis) | 9 Ara; güncelleme 10 Ara 08:48 UTC | KB tablosu |
| [Qualys](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now) | 9 Ara | Düzeltme sırası |
| [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/) | 9 Ara | Gözlenen saldırı sırası, tespit kuralları |
| [Arctic Wolf](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/) | 9 Ara | Dosya ve başlık izleri |
| [Prophet Security](https://www.prophetsecurity.ai/blog/nemesiis) | 9 Ara | Anahtar döndürme sırası |
| [watchTowr SSS](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/) | 8 Ara 20:00 UTC; güncelleme 9 Ara | Etkilenen sürüm aralıkları |
| [nemesiis.org](https://nemesiis.org/) | "8 Ara 21:10 UTC itibarıyla" | Sabit sürüm tablosu |
| [Searchlight Cyber](https://www.slcyber.io/research/nemesiis) (keşfeden) | 8 Ara | Duyuru; teknik yazıyı Picus üzerinden okudum |
| [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) | Tek commit, 8 Ara 2026 | Denetim aracı (bkz. Bölüm 10) |

**Okuyamadığım birincil kaynak:** Microsoft'un MSRC sayfası (JavaScript ile oluşturulduğu için içerik gelmedi). KB numaraları ve sabit sürümler MSRC'yi aktaran dört ayrı kaynaktan alındı ve birbiriyle tutarlı. Bu makinede de doğrulandı: Windows 11 26H2 üzerinde KB5137299 kurulu ve `System.Web.dll` sürümü tabloda yazan 4.8.10011.0.

## 3. Zaman çizelgesi (UTC)

| Zaman | Olay | Kaynak |
|---|---|---|
| 2 Ara | Searchlight Cyber ve OpenAI zafiyeti Microsoft'a bildirdi | Searchlight, Tenable |
| 8 Ara | Microsoft yamayı yayımladı; Searchlight teknik ayrıntı vermeden duyurdu; VulnCheck kavram kanıtı yayımladı; Microsoft Azure WAF kurallarını yayımladı | Tenable, Picus |
| 9 Ara 08:56 | Bilinen ilk istismar isteği (23.166.88.6) | Field Effect |
| 9 Ara 09:22 | Avrupa'da bir sunucuda etkinlik | Acronis |
| 9 Ara | Searchlight tam teknik yazıyı yayımladı; CISA KEV'e ekledi (federal son tarih 12 Ara) | Tenable |
| 9 Ara 16:37 | 532'den fazla sunucu | Huntress |
| 9 Ara 21:00 | 1.579'dan fazla sunucu, yaklaşık 1.437 kuruluş | Huntress |
| 9 Ara öğleden sonra | İkinci dalga: test komutu atlanıyor, Defender dışlaması eklenip yük indiriliyor | Acronis |
| 10 Ara 02:30 | 2.261 sunucu | Huntress |
| 10 Ara | Microsoft zafiyeti "istismar ediliyor" olarak işaretledi; KEV kaydına fidye yazılımı kullanımı notu eklendi; CVE-2026-105519 için bant dışı güncelleme | Tenable |
| 10 Ara 14:34 | 3.004 sunucu | Huntress |
| 10 Ara 21:16 | **3.247 sunucu, yaklaşık 2.945 kuruluş** | Huntress |

Bu sayılar yalnızca Huntress'in izlediği ortamları kapsar. Unit 42, yamadan önceki hafta internete açık 1,2 milyondan fazla ASP.NET örneği saydı.

## 4. Zafiyet nedir, kim etkilenir

- **Tür:** kod enjeksiyonu (CWE-94), CVSS 9.8. Bellek bozulması değil, mantık hatası zinciri.
- **Koşul:** sunucuda IIS ve klasik ASP.NET etkin olması yeterli. Belirli bir uygulama, özel ayar veya hesap gerekmez; varsayılan site bile yeterlidir.
- **Etkilenen .NET Framework:** 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8, 4.8.1.
- **Etkilenen Windows:** Server 2016, 2019, 2022, 2025; Windows 10 ve 11. Server 2012 ve 2012 R2 de zafiyetli, ancak yama yok (uzatılmış destek Ekim 2026'da bitti).
- **Aynı kodu kullanan ürünler:** Exchange, SharePoint, WSUS, RD Web Access. Exchange'de kimlik doğrulamasız, SharePoint'te içerik düzenleme yetkisi olan hesapla çalıştığı bildirildi.
- **Etkilenmeyen:** ASP.NET Core, .NET 5+, ASP.NET özelliği kurulu olmayan IIS.
- **Aynı sunucuda biri etkilenirse:** ASP.NET Core sitesi barındıran sunucu, üzerindeki başka bir klasik ASP.NET sitesi üzerinden yine ele geçirilebilir.

## 5. Sızma nasıl gerçekleşiyor

Saldırgan, sunucuda zaten bulunan bir ASP.NET sayfasını kendi kodunu içerecek biçimde derletir. Zincir dört adımdır (kaynak: Searchlight teknik yazısı, Picus ve Unit 42 aktarımı):

1. **Üç noktalı dizin geçişi.** Eski yol işleme (legacy path handling) açıkken `/.../` gibi üç veya daha fazla noktalı bölümler `..` olarak yorumlanır. Yol 259 karakteri aşınca ASP.NET'in şüpheli yol denetimi daha zayıf bir denetime düşer; saldırgan yolu doldurarak web kökünün dışına çıkar.
2. **Kayan sorgu işaretçisi.** Çerezsiz oturum (`/(X(...))/`) işleme kodundaki (`aspnet_filter.dll`) bir hata, `..` ve `?` birleşiminde sorgu dizgisinin bir parçasını yola taşır. IIS'in kendi geçiş koruması bu noktada uygulanmaz.
3. **Yasak karakter kaçırma.** `:` gibi karakterler normalde reddedilir; denetim yanlış alan üzerinde yapıldığı için geçer ve uzunluk sınırı da devre dışı kalır.
4. **VB.NET kod enjeksiyonu.** Hedef, `C:\Windows\WinSxS` altındaki `aspnet_webadmin` klasöründe duran ve dil belirtmediği için VB.NET olarak derlenen bir `default.aspx` dosyasıdır. Derleyici dosya adını kaçış uygulamadan kaynak koda yazar. Saldırgan dosya adına Unicode tırnak ve satır ayırıcı (U+2028) koyarak dizgiden çıkar ve kendi VB kodunu ekler. Kod bir tür başlatıcı (`Shared Sub New`) içinde olduğundan, ASP.NET hata fırlatmadan **önce** çalışır.

Sonuç: kod `w3wp.exe` içinde, uygulama havuzu kimliğiyle çalışır. Varsayılan havuz kimliği kimliğe bürünme yetkisi taşıdığından SYSTEM'e yükselmek kolaydır (GodPotato ile yapıldığı görüldü). Havuz zaten SYSTEM veya hizmet hesabıyla çalışıyorsa saldırgan o yetkiyle başlar.

**Savunma açısından önemli sonuçlar:**
- İstek HTTP 500 dönse bile kod çalışmış olabilir. 404 de "yamalı" anlamına gelmez; saldırganlar doğru klasör sürümünü bulana kadar deneme yapar.
- http.sys birçok denemeyi IIS'e ulaşmadan 400 ile reddeder; bunlar yalnızca `HTTPERR` loglarında görünür.
- Bazı yoklamalar hiç alt süreç başlatmaz, yalnızca yanıta bir başlık ekler. Alt süreç yokluğu temiz olduğunu göstermez.

## 6. Saldırganlar içeri girince ne yapıyor

Gözlenen sıra (Recon InfoSec, Field Effect, Huntress, Acronis, Unit 42):

1. **Doğrulama:** `whoami`, basit bir aritmetik komutu veya özel yanıt başlığı.
2. **Çıktı okuma:** komut çıktısı `C:\Windows\Temp\o_<6 karakter>.txt` dosyasına yazılır, sonraki istekle okunur.
3. **Keşif:** `hostname`, `ipconfig`, `systeminfo`, `tasklist`, `netstat`, `net user`.
4. **Sır toplama:** yapılandırma dosyalarında `machineKey` araması, `AutoGenKeys` kayıt defteri sorgusu, web kökünde bağlantı dizesi ve bulut anahtarı araması, AWS/Azure/GCP üst veri servisine istek.
5. **Yük indirme:** PowerShell veya `certutil` ile; engellenirse Base64 parçalarını birleştirerek.
6. **Kalıcılık:** zamanlanmış görevler (`WinComponent`, `WinUpdate`, `WinWatchdog`), Run kaydı, başlangıç kısayolu, `svc_iis*` adlı gizli yönetici hesabı, web shell (`aspnet_client` altında masum adlarla), Defender dışlaması.
7. **Kullanım:** kripto madenciliği (XMRig), uzaktan erişim araçları (TDGate, NukeRAT, Nim tabanlı ajan), Cobalt Strike, parola hırsızı, birden çok fidye yazılımı girişimi (Mallox dâhil).

Birden fazla grup aynı açığı kullanıyor; belirli bir aktöre atıf yapılmadı.

## 7. Nasıl kapatılır

### 7.1 Yama (zorunlu)

Sunucunun Windows yapısına ve .NET sürümüne uyan güncellemeyi kurun, ardından **yeniden başlatın**.

| Windows | .NET Framework | Güncelleme | Düzeltilmiş `System.Web.dll` |
|---|---|---|---|
| Server 2025, Windows 11 24H2/25H2 | 3.5 ve 4.8.1 | KB5137282 | 2.0.50727.9192 ve 4.8.9366.0 |
| Server 2022 | 3.5 ve 4.8.1 | KB5137284 | 2.0.50727.9192 ve 4.8.9366.0 |
| Server 2022 | 3.5 ve 4.8 | KB5137287 | 2.0.50727.9192 ve 4.8.4813.0 |
| Server 2019, Windows 10 1809 | 3.5 ve 4.8 | KB5137289 | 2.0.50727.9077 ve 4.8.4813.0 |
| Server 2019, Windows 10 1809 | 3.5 ve 4.6.2 – 4.7.2 | KB5137290 | 2.0.50727.9077 ve 4.7.4152.0 |
| Server 2016, Windows 10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016, Windows 10 1607 | 3.5 ve 4.6.2 – 4.7.2 | KB5134786 | 2.0.50727.8990 ve 4.7.4152.0 |
| Windows 10 21H2/22H2 | 3.5 ve 4.8.1 / 4.8 | KB5137285 / KB5137288 | 4.8.9366.0 / 4.8.4813.0 |
| Windows 11 26H2 | 3.5 ve 4.8.1 | KB5137299 | 2.0.50727.9192 ve 4.8.10011.0 |
| Windows 11 26H1 | 4.8.1 / 3.5 | KB5137297 / KB5138063 | 4.8.9366.0 / 2.0.50727.9192 |
| Windows 11 23H2 | 3.5 ve 4.8.1 | çelişkili (aşağıda) | 2.0.50727.9192 ve 4.8.9366.0 |
| **Server 2012, 2012 R2** | – | **yok** | – |

Dikkat edilecekler:
- Server 2016'da .NET 4.8 ile birlikte 3.5 de etkinse **iki** güncelleme gerekir: KB5137295 ve KB5134786.
- Doğrulama için KB adına değil dosya sürümüne bakın. Diskteki her `System.Web.dll` kopyası (Framework klasörleri ve GAC) düzeltilmiş sürümde veya üstünde olmalı.
- Yük dengeleyici arkasındaki her düğümü ayrı ayrı yeniden başlatın.

### 7.2 İlişkili iki zafiyet

- **CVE-2026-145705 ("iis2bleed"):** HTTP.sys'te sınır dışı okuma, CVSS 7.5. `web.config` içeriğini ve dolayısıyla machineKey'i sızdırabilir. **Aralık Windows toplu güncellemesiyle** kapanır; .NET güncellemesi bunu kapatmaz.
- **CVE-2026-105519:** IIS yol eşdeğerliği zafiyeti, CVSS 8.1, istismar ediliyor. Forms kimlik doğrulaması ve yapılandırma tabanlı erişim kısıtı kullanan siteleri etkiler. 10 Aralık'ta bant dışı güncelleme yayımlandı; KEV son tarihi 13 Aralık.

### 7.3 Yama hemen kurulamıyorsa

Microsoft resmî bir geçici çözüm listelemiyor. Aşağıdakiler yalnızca zaman kazandırır:

1. **Erişimi kısıtlayın:** sunucuyu internetten çekin veya VPN / IP izin listesiyle sınırlayın. En etkili geçici önlem budur.
2. **WAF kuralı:** Azure WAF özel kuralı (CVE2026142748), Akamai 3000993, Check Point CPAI-2026-19574, Palo Alto 97885, Snort 1.67595.1. Hepsi bilinen istek kalıplarını keser; varyantları kaçırabilir.
3. **Eski yol işlemeyi kapatmak** (VulnCheck önerisi): uygulamanın yapılandırmasında `Switch.System.IO.UseLegacyPathHandling=false`. İstismar için bunun gerekli olduğu "düşünülüyor"; Bitdefender'in testinde hedef çerçeve belirtmeyen sitede etkisiz kaldı. Uygulamanın tüm yol davranışını değiştirir; test etmeden uygulamayın.
4. **Uç nokta koruması açığı kapatmaz.** Yalnızca sonrasındaki bazı davranışları yakalar.

### 7.4 Yamadan sonra

1. **machineKey döndürün.** CISA, internete açık veya açık kalmış olabilecek her sunucuda yamadan sonra anahtarların döndürülmesini istiyor. Acronis ve SANS, hiçbir iz bulunmasa bile 8 Aralık'tan sonra yamasız kalmış her sunucu için aynısını söylüyor. Sırayı bozmayın: yamadan **önce** döndürülen anahtar aynı yolla yeniden çalınır.
   - Otomatik anahtarlar: `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<havuz SID>` silinir, havuz yeniden başlatılır.
   - Sabit anahtarlar: `web.config` veya `machine.config` içindeki değer, anahtarı paylaşan **tüm** sunucularda aynı anda değiştirilir.
   - Oturumlar düşer; yedekten dönen sunucu eski anahtarı geri getirir.
2. **Diğer sırları değiştirin:** bağlantı dizeleri, hizmet hesabı parolaları, API ve bulut anahtarları, sertifika özel anahtarları. Bulutta çalışan sunucunun rol kimliğini de açığa çıkmış sayın.
3. **8 Aralık'a kadar geriye dönük iz arayın,** sunucu yamalı olsa bile.
4. **Keşif komutlarının ötesinde etkinlik varsa** sunucuyu 8 Aralık öncesi temiz yedekten yeniden kurun.
5. **Etki alanı denetleyicisi etkilendiyse** tüm etki alanı kimlik bilgilerini açığa çıkmış sayın.

## 8. Ele geçirilme nasıl anlaşılır

| Nerede | Ne aranır |
|---|---|
| IIS logları (`C:\inetpub\logs\LogFiles`) ve HTTPERR (`C:\Windows\System32\LogFiles\HTTPERR`) | Yolda `aspnet_webadmin` veya `WinSxS`; `/.../` dizileri; yolda Unicode tırnak ve satır ayırıcı; `Shared+Sub+New`; çerezsiz oturum belirteciyle birlikte `..?\..`; 250 – 300 karakterlik yol ve boş User-Agent |
| `C:\Windows\Temp` ve uygulama havuzu geçici klasörleri | `o_<6 karakter>.txt`, `nmx_<8 hex>.txt`, `s.b64`, `p.ps1`, `gp.exe`, `svchost.exe`, `EdgeComponentStaging` klasörü |
| Web kökleri | `w<8 hex>.aspx`, `_vti_<6 hex>.aspx`, `ant.aspx`; `aspnet_client` altında betik; 8 Aralık'tan sonra oluşan veya değişen `.aspx` / `.ashx` |
| `Temporary ASP.NET Files` | WinSxS taşıyıcı sayfasına ait derleme kalıntısı |
| Süreçler | `w3wp.exe` altında `cmd`, `powershell`, `certutil`, `whoami`; beklenmedik `vbc.exe` |
| Kalıcılık | `WinComponent`, `WinUpdate`, `WinWatchdog` görevleri; `C:\ProgramData\winsvc.exe`; `C:\ProgramData\netsvc\`; `svc_iis*` hesabı; tanımadığınız Defender dışlaması |
| Ağ | 149.104.111.71, 179.43.175.22, 45.86.68.64, 45.248.9.172, 129.226.91.205 gibi yük sunucularına bağlantı |

Göstergeler hızla değişiyor; dosya adları ve adresler dönüşümlü. Adres eşleşmesi tek başına kanıt değildir, eşleşmemesi de temiz olduğunu göstermez. Bellekte çalışan yükler diskte iz bırakmaz.

Bu klasördeki `NemesIISGuard.exe` yukarıdakilerin hepsini otomatik denetler (bkz. [KULLANIM.md](KULLANIM.md)).

## 9. Çelişkiler ve doğrulayamadıklarım

- **Windows 11 23H2 KB numarası:** nemesiis.org "listede var ama katalogda yok" diyor, Aikido KB5137286 veriyor. Microsoft Update Catalog'dan doğrulayın.
- **İstismar durumu:** 8 – 9 Aralık tarihli bazı sayfalar hâlâ "istismar yok" yazıyor. Bu eski anlık görüntüdür; 10 Aralık kaynakları etkin istismarı doğruluyor.
- **Loglarda WinSxS görünür mü:** Huntress, Recon ve Blackpoint logda `aspnet_webadmin` gördüklerini bildiriyor; OffSeq kendi testinde IIS'in bu işaretleri logdan sildiğini yazıyor. Araç her iki durumu da arıyor.
- **Anahtar döndürme kapsamı:** Prophet kanıt varsa, Acronis ve SANS her durumda döndürün diyor. Raporda sıkı olanı esas aldım.
- **`winsvc.exe` konumu:** Field Effect `C:\ProgramData`, Blackpoint `%APPDATA%\Microsoft\EdgeUpdate` veriyor. Araç ikisine de bakıyor.
- **Okumadıklarım:** MSRC sayfası, Microsoft'un Azure WAF yazısı, Searchlight'ın tam teknik yazısı, Acronis'in ayrı IOC dosyası, Huntress sayfasının son bölümü (yalnızca özetini gördüm; oradan gelen üç özet değeri araçta "doğrulanmamış" olarak işaretli).

## 10. offseq/nemesiis-check deposunun analizi

Depoyu klonlamadan ve hiçbir dosya indirmeden, yalnızca tarayıcıda okuyarak inceledim (10 Aralık 22:50 UTC civarı, `main` dalı, commit `bffb494`).

**Depo:** OffSeq adlı Avrupa merkezli (Letonya bağlantılı; CERT.LV açıklama programına üye) bir güvenlik şirketine ait. 13 depo, 37 takipçi. Bu depo 56 yıldız, 11 çatal, MIT lisanslı, tek commit (8 Aralık 2026), tek katkıcı. Yayımlanmış ikili dosya yok.

**İçerik ve ne yaptıkları:**

| Dosya | İşlev | Değerlendirme |
|---|---|---|
| `Check-NemesIIS.ps1` | Sunucuda yama durumu | Tamamını okudum. Salt okunur: kayıt defteri, dosya sürümleri, IIS yapılandırması, kurulu KB'ler, çalışan `w3wp` modülleri. Ağ erişimi, indirme, yazma, gizlenmiş kod yok. JSON basar. |
| `hunt_iis_logs.py` | IIS ve HTTPERR loglarında deneme arama | Tamamını okudum. Yalnızca standart kitaplık, çevrimdışı. Microsoft'un Azure WAF düzenli ifadelerini ve Corelight imzalarının eşdeğerini içerir. |
| `nemesiis_exposure.py` | Dışarıdan "burada ASP.NET var mı" taraması | Tamamını okudum. Hedefe altı zararsız GET gönderir; istismar biçimli yolları kendisi reddeder. Başka hiçbir yere veri göndermez. |
| `queries/` | Sentinel (KQL) ve Splunk sorguları | Okudum; yalnızca sorgu metni. |
| `.github/workflows/ci.yml` | Testleri çalıştırır | Okudum; salt okuma izniyle, sır kullanmıyor. |
| `tests/` | Birim testleri ve log örnekleri | Dört test dosyasını riskli çağrılar açısından taradım: yalnızca yerel döngü adresi ve deponun kendi betikleri. Örnek log dosyalarını açmadım. |

**Sonuç: kötü niyetli veya riskli bir şey bulmadım.** İstismar kodu, indirme, şifrelenmiş içerik, kalıcılık veya dışarıya veri gönderimi yok. Kod özenli yazılmış.

**Bilmeniz gerekenler:**
1. PowerShell betiği 32 bit başlatılırsa kendini `-ExecutionPolicy Bypass` ile 64 bit olarak yeniden çalıştırır. Zararsız, ama uç nokta koruması bunu işaretleyebilir.
2. Dış tarayıcı TLS sertifikasını doğrulamaz ve eski şifreleri bilerek kabul eder (eski sunuculara ulaşmak için). Yanıt gövdelerini kanıt klasörüne yazar; bu dosyalar hassas içerik barındırabilir. Yalnızca kendi sunucularınızı tarayın.
3. Tek commit ve tek yazar var; imzalı sürüm yok. Kullanacaksanız `bffb494` commit'ine sabitleyin; depo sonradan değişirse yeniden gözden geçirin. Benim incelemem yalnızca bu commit için geçerli.
4. Yalnızca tespit yapar. Yama kurmaz, saldırı izi (web shell, kalıcılık, anahtar hırsızlığı) aramaz, anahtar döndürmez, sürekli gözetim sunmaz. Python araçları için sunucuda Python 3.9+ gerekir.
5. Bilinmeyen Windows yapılarını ve desteklenmeyen .NET hatlarını "düzeltme yok" olarak sınıflandırır; bu doğru ve temkinli bir yaklaşım.

**Bu depodan ne aldım:** İşletim sistemi yapısına göre sabit sürüm matrisini dört kaynakla karşılaştırıp aynı mantığı kendi aracımda kullandım (kaynak kodda belirtildi). Log çözümleme yaklaşımını (artı işaretinin boşluk sayılması, çift URL çözme, bozuk kodlanmış Unicode, HTTPERR'in önemi) kendi C# kodumla bağımsız olarak uyguladım. Kodlarını kopyalamadım.

## 11. Bu rapor neyi kapsamıyor

- Sunucularınızın hiçbirine erişmedim; müşterilerinizin gerçek durumu ancak aracı çalıştırınca görülür.
- Bu bir olay müdahale hizmetinin yerini tutmaz. Kritik bulgu çıkan sunucu için adli inceleme gerekir.
- Göstergeler 10 Aralık 22:30 UTC itibarıyladır.
