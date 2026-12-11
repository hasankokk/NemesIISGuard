using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace NemesIISGuard
{
    // Duzeltme islemleri, gozetim, zamanlanmis gorev, filo ozeti
    static partial class Program
    {
        static string AppCmd { get { return Path.Combine(Sys32, @"inetsrv\appcmd.exe"); } }
        static string AppHostPath { get { return Path.Combine(Sys32, @"inetsrv\config\applicationHost.config"); } }
        static bool BaseDirHardened;

        // Veri klasoru (raporlar, karantina, islem gunlugu) yalnizca Administrators ve SYSTEM tarafindan erisilebilir olmali.
        static void EnsureBaseDir()
        {
            Directory.CreateDirectory(BaseDir);
            if (BaseDirHardened || !IsAdmin()) return;
            BaseDirHardened = true;
            try
            {
                string outp;
                RunProc(Path.Combine(Sys32, "icacls.exe"),
                    "\"" + BaseDir + "\" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F", out outp, 30000);
            }
            catch { }
        }

        static void Log(string s)
        {
            P(s);
            try
            {
                EnsureBaseDir();
                File.AppendAllText(Path.Combine(BaseDir, "actions.log"),
                    DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", Inv) + "Z " + s + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
        }

        static void TryFix(string name, Action a)
        {
            try { a(); }
            catch (Exception ex) { Log("HATA (" + name + "): " + ex.Message); }
        }

        // =====================================================================================
        //  Windows Update (WUA COM)
        // =====================================================================================
        static dynamic WuaSearch(out dynamic session)
        {
            Type t = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (t == null) throw new InvalidOperationException("Windows Update Agent bulunamadı.");
            session = Activator.CreateInstance(t);
            try { session.ClientApplicationID = "NemesIISGuard"; } catch { }
            dynamic searcher = session.CreateUpdateSearcher();
            return searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");
        }

        static string UpdateKbs(dynamic u)
        {
            List<string> l = new List<string>();
            try
            {
                dynamic kbs = u.KBArticleIDs;
                int n = (int)kbs.Count;
                for (int i = 0; i < n; i++)
                {
                    string id = (string)kbs.Item(i);
                    l.Add("KB" + id);
                }
            }
            catch { }
            return string.Join(",", l.ToArray());
        }

        static bool IsDotNetUpdate(string title, string kbs)
        {
            if (title.IndexOf(".NET Framework", OIC) >= 0) return true;
            foreach (string kb in kbs.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                if (Ioc.FixKbs.Contains(kb, StringComparer.OrdinalIgnoreCase)) return true;
            return false;
        }

        static bool IsSecurityUpdate(dynamic u, string title)
        {
            try
            {
                string sev = (string)u.MsrcSeverity;
                if (!string.IsNullOrEmpty(sev)) return true;
            }
            catch { }
            return title.IndexOf("Cumulative Update", OIC) >= 0 || title.IndexOf("Security", OIC) >= 0
                || title.IndexOf("Toplu G", OIC) >= 0 || title.IndexOf("venlik", OIC) >= 0;
        }

        static string WuaCode(int c)
        {
            switch (c)
            {
                case 2: return "BAŞARILI";
                case 3: return "HATALARLA TAMAMLANDI";
                case 4: return "BAŞARISIZ";
                case 5: return "İPTAL";
                case 1: return "SÜRÜYOR";
                default: return "BAŞLAMADI";
            }
        }

        static void CollectPendingUpdates(Report r)
        {
            dynamic session;
            dynamic res = WuaSearch(out session);
            int n = (int)res.Updates.Count;
            for (int i = 0; i < n; i++)
            {
                dynamic u = res.Updates.Item(i);
                string title = (string)u.Title;
                string kbs = UpdateKbs(u);
                bool sec = IsSecurityUpdate(u, title);
                if (IsDotNetUpdate(title, kbs) || sec) r.PendingUpdates.Add(title + (kbs.Length > 0 ? " [" + kbs + "]" : ""));
            }
            if (r.PendingUpdates.Count > 0)
                AddF(r, "ORTA", "YAMA", "Windows Update'te " + r.PendingUpdates.Count + " ilgili güvenlik güncellemesi bekliyor",
                    "Kurmak için: NemesIISGuard.exe fix --patch-all --reboot", null, false);
        }

        static bool FixPatch(bool all)
        {
            Log("Windows Update sorgulanıyor (birkaç dakika sürebilir)...");
            dynamic session;
            dynamic res = WuaSearch(out session);
            Type ct = Type.GetTypeFromProgID("Microsoft.Update.UpdateColl");
            dynamic coll = Activator.CreateInstance(ct);
            int n = (int)res.Updates.Count;
            List<string> titles = new List<string>();
            for (int i = 0; i < n; i++)
            {
                dynamic u = res.Updates.Item(i);
                string title = (string)u.Title;
                string kbs = UpdateKbs(u);
                bool sec = IsSecurityUpdate(u, title);
                if (!IsDotNetUpdate(title, kbs) && !(all && sec)) continue;
                bool eula = (bool)u.EulaAccepted;
                if (!eula) { Log("  ATLANDI (lisans onayı gerektiriyor, elle kurun): " + title); continue; }
                Log("  Seçildi: " + title);
                titles.Add(title);
                coll.Add(u);
            }
            if (titles.Count == 0)
            {
                Log("Kurulacak uygun güncelleme bulunamadı. Sunucu WSUS kullanıyorsa güncelleme onaylanmamış olabilir; "
                    + "Microsoft Update Catalog'dan elle indirin: https://www.catalog.update.microsoft.com/ (aranacak KB: taramadaki öneri).");
                return false;
            }
            dynamic dl = session.CreateUpdateDownloader();
            dl.Updates = coll;
            Log("İndiriliyor (" + titles.Count + " güncelleme)...");
            dynamic dres = dl.Download();
            Log("İndirme sonucu: " + WuaCode((int)dres.ResultCode));
            dynamic inst = session.CreateUpdateInstaller();
            inst.Updates = coll;
            Log("Kuruluyor...");
            dynamic ires = inst.Install();
            bool reboot = (bool)ires.RebootRequired;
            Log("Kurulum sonucu: " + WuaCode((int)ires.ResultCode) + (reboot ? "  -> YENİDEN BAŞLATMA GEREKLİ" : ""));
            for (int i = 0; i < titles.Count; i++)
            {
                try
                {
                    dynamic ur = ires.GetUpdateResult(i);
                    Log("   " + WuaCode((int)ur.ResultCode) + " : " + titles[i]);
                }
                catch { }
            }
            return reboot;
        }

        // =====================================================================================
        //  Gecici IIS engeli (Istek Filtreleme)
        // =====================================================================================
        static void FixMitigate()
        {
            if (!File.Exists(AppCmd)) { Log("  appcmd.exe yok (IIS kurulu değil); --mitigate atlandı."); return; }
            string txt = ReadSmallText(AppHostPath, 32 * 1024 * 1024) ?? "";
            if (txt.IndexOf("RequestFilteringModule", OIC) < 0)
            {
                Log("  İstek Filtreleme modülü kurulu değil (Web-Filtering özelliği); --mitigate atlandı.");
                return;
            }
            string outp;
            string bk = "NemesIISGuard-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", Inv);
            int rc = RunProc(AppCmd, "add backup \"" + bk + "\"", out outp, 120000);
            Log("  IIS yapılandırma yedeği alındı: " + bk + " (rc=" + rc + ")  geri yükleme: appcmd restore backup \"" + bk + "\"");
            foreach (string seq in Ioc.MitigationSequences)
            {
                if (Regex.IsMatch(txt, "<add\\s+sequence=\"" + Regex.Escape(seq) + "\"", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                {
                    Log("  zaten var: " + seq);
                    continue;
                }
                rc = RunProc(AppCmd, "set config -section:system.webServer/security/requestFiltering /+\"denyUrlSequences.[sequence='" + seq + "']\" /commit:apphost", out outp, 60000);
                Log("  engel dizisi eklendi: " + seq + " (rc=" + rc + ") " + outp.Trim());
            }
            Log("  NOT: Bu, bilinen istismar isteğindeki sabit yol parçalarını reddeden ek bir katmandır; farklı varyantları kaçırabilir ve yamanın yerini tutmaz.");
        }

        static void FixUnmitigate()
        {
            if (!File.Exists(AppCmd)) { Log("  appcmd.exe yok; --unmitigate atlandı."); return; }
            string outp;
            foreach (string seq in Ioc.MitigationSequences)
            {
                int rc = RunProc(AppCmd, "set config -section:system.webServer/security/requestFiltering /-\"denyUrlSequences.[sequence='" + seq + "']\" /commit:apphost", out outp, 60000);
                Log("  engel dizisi kaldırıldı: " + seq + " (rc=" + rc + ") " + outp.Trim());
            }
        }

        // =====================================================================================
        //  machineKey dondurme (otomatik uretilen anahtarlar)
        // =====================================================================================
        static void FixRotateKeys(Report r, bool force)
        {
            if (r.PatchVerdict != "YAMALI" && !force)
            {
                Log("  --rotate-keys ATLANDI: sunucu henüz 'YAMALI' durumda değil (" + r.PatchVerdict + "). Yama öncesi döndürülen anahtar aynı yolla yeniden çalınabilir. "
                    + "Önce yamalayıp yeniden başlatın, sonra bu komutu tekrar çalıştırın (zorlamak için --force).");
                return;
            }
            int deleted = 0;
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (RegistryKey asp = b.OpenSubKey(@"SOFTWARE\Microsoft\ASP.NET"))
                {
                    if (asp == null) continue;
                    foreach (string v in asp.GetSubKeyNames())
                    {
                        using (RegistryKey ag = asp.OpenSubKey(v + @"\AutoGenKeys", true))
                        {
                            if (ag == null) continue;
                            foreach (string sid in ag.GetSubKeyNames())
                            {
                                ag.DeleteSubKeyTree(sid);
                                deleted++;
                                Log("  silindi: HKLM" + (view == RegistryView.Registry32 ? "(32)" : "") + "\\SOFTWARE\\Microsoft\\ASP.NET\\" + v + "\\AutoGenKeys\\" + sid);
                            }
                        }
                    }
                }
            }
            using (RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            {
                foreach (string sid in hku.GetSubKeyNames())
                {
                    if (sid.EndsWith("_Classes", OIC)) continue;
                    try
                    {
                        using (RegistryKey asp = hku.OpenSubKey(sid + @"\Software\Microsoft\ASP.NET"))
                        {
                            if (asp == null) continue;
                            foreach (string v in asp.GetSubKeyNames())
                            {
                                using (RegistryKey k = asp.OpenSubKey(v, true))
                                {
                                    if (k == null) continue;
                                    foreach (string name in k.GetValueNames())
                                    {
                                        if (!name.StartsWith("AutoGenKey", OIC)) continue;
                                        k.DeleteValue(name, false);
                                        deleted++;
                                        Log("  silindi: HKU\\" + sid + "\\Software\\Microsoft\\ASP.NET\\" + v + "\\" + name);
                                    }
                                }
                            }
                        }
                    }
                    catch (Exception ex) { Log("  okunamadı: HKU\\" + sid + " (" + ex.Message + ")"); }
                }
            }
            Log("  Silinen otomatik anahtar sayısı: " + deleted + " (ASP.NET ilk istekte yenisini üretir)");

            if (File.Exists(AppCmd))
            {
                string outp;
                RunProc(AppCmd, "list apppool /text:name", out outp, 60000);
                foreach (string raw in outp.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string name = raw.Trim();
                    if (name.Length == 0) continue;
                    string o2;
                    int rc = RunProc(AppCmd, "recycle apppool /apppool.name:\"" + name + "\"", out o2, 60000);
                    Log("  havuz geri dönüştürüldü: " + name + " (rc=" + rc + ")");
                }
            }
            foreach (AppInfo a in r.Apps.Where(x => x.MachineKey != null && x.MachineKey.StartsWith("SABİT", StringComparison.Ordinal)))
                Log("  DİKKAT: " + a.Site + a.App + " SABİT machineKey kullanıyor; bu komut onu değiştirmez. 'genkey' ile üretip web.config'e (çiftlikteki tüm sunucularda aynı anda) elle uygulayın.");
            Log("  NOT: Durdurulmuş havuzların kullanıcı kovanı yüklü olmadığından anahtarı silinememiş olabilir; havuzu başlatıp komutu yineleyin.");
        }

        // =====================================================================================
        //  Karantina ve guvenlik duvari
        // =====================================================================================
        static void FixQuarantine(Report r)
        {
            List<Finding> q = r.Findings.Where(f => f.Quarantinable && f.Path != null && File.Exists(f.Path))
                .GroupBy(f => f.Path.ToLowerInvariant()).Select(g => g.First()).ToList();
            if (q.Count == 0) { Log("  Karantinaya alınacak kesin IOC dosyası yok."); return; }
            string dir = Path.Combine(Path.Combine(BaseDir, "quarantine"), DateTime.Now.ToString("yyyyMMdd-HHmmss", Inv));
            Directory.CreateDirectory(dir);
            StringBuilder man = new StringBuilder();
            man.AppendLine("# NemesIISGuard karantina listesi - " + DateTime.UtcNow.ToString("u", Inv));
            man.AppendLine("# karantina_dosyasi | ozgun_yol | sha256 | olusturma_utc | degisiklik_utc | bulgu");
            int i = 0;
            foreach (Finding f in q)
            {
                try
                {
                    FileInfo fi = new FileInfo(f.Path);
                    string hash = Sha256(f.Path) ?? "?";
                    string dest = Path.Combine(dir, (++i).ToString("000", Inv) + "_" + fi.Name + ".quar");
                    string created = Ts(fi.CreationTimeUtc), modified = Ts(fi.LastWriteTimeUtc);
                    File.Move(f.Path, dest);
                    man.AppendLine(Path.GetFileName(dest) + " | " + f.Path + " | " + hash + " | " + created + " | " + modified + " | " + f.Title);
                    Log("  karantinaya alındı: " + f.Path + "  ->  " + dest);
                }
                catch (Exception ex) { Log("  TAŞINAMADI: " + f.Path + " (" + ex.Message + ")"); }
            }
            File.WriteAllText(Path.Combine(dir, "manifest.txt"), man.ToString(), Encoding.UTF8);
            Log("  Karantina klasörü: " + dir + "  (dosyalar silinmedi; kanıt olarak saklayın)");
        }

        static void FixUnblockIocs(bool silent)
        {
            string netsh = Path.Combine(Sys32, "netsh.exe");
            string outp;
            foreach (string n in new[] { "NemesIISGuard-IOC-In", "NemesIISGuard-IOC-Out" })
            {
                int rc = RunProc(netsh, "advfirewall firewall delete rule name=\"" + n + "\"", out outp, 60000);
                if (!silent) Log("  kural kaldırıldı: " + n + " (rc=" + rc + ")");
            }
        }

        static void FixBlockIocs()
        {
            string netsh = Path.Combine(Sys32, "netsh.exe");
            string outp;
            FixUnblockIocs(true);
            string all = string.Join(",", Ioc.C2Ips.Concat(Ioc.ScannerIps).Distinct().ToArray());
            string c2 = string.Join(",", Ioc.C2Ips);
            int rc = RunProc(netsh, "advfirewall firewall add rule name=\"NemesIISGuard-IOC-In\" dir=in action=block remoteip=" + all, out outp, 60000);
            Log("  gelen engel kuralı (" + (Ioc.C2Ips.Length + Ioc.ScannerIps.Length) + " adres): rc=" + rc + " " + outp.Trim());
            rc = RunProc(netsh, "advfirewall firewall add rule name=\"NemesIISGuard-IOC-Out\" dir=out action=block remoteip=" + c2, out outp, 60000);
            Log("  giden engel kuralı (" + Ioc.C2Ips.Length + " C2 adresi): rc=" + rc + " " + outp.Trim());
            Log("  NOT: Adresler dönüşümlüdür; bu kural yalnızca bilinenleri keser. Windows Güvenlik Duvarı kapalıysa etkisizdir.");
        }

        // =====================================================================================
        //  fix komutu
        // =====================================================================================
        static int CmdFix(Options o)
        {
            if (!IsAdmin())
            {
                P("HATA: 'fix' komutu yönetici yetkisi gerektirir (Yönetici olarak çalıştırın).", ConsoleColor.Red);
                return 5;
            }
            bool any = o.Patch || o.PatchAll || o.Mitigate || o.Unmitigate || o.RotateKeys || o.Quarantine || o.BlockIocs || o.UnblockIocs || o.Reboot;
            if (!Quiet) Console.Error.WriteLine(T("Mevcut durum taranıyor..."));
            bool q0 = Quiet;
            Quiet = true;
            Report r = Scan(o);
            Quiet = q0;
            P("");
            P(" Sunucu: " + r.Host + "  |  " + r.Os);
            PrintVerdictLines(r);
            P("");
            if (!any)
            {
                P("Hiçbir düzeltme işlemi seçilmedi. Bu sunucu için öneriler:", ConsoleColor.White);
                int n = 1;
                foreach (string a in r.Actions) P("  " + (n++) + ") " + a);
                P("");
                P("İşlem listesi için: NemesIISGuard.exe help");
                return r.ExitCode;
            }

            List<string> plan = new List<string>();
            if (o.Unmitigate) plan.Add("IIS İstek Filtreleme'den geçici engel dizilerini KALDIR");
            if (o.Mitigate) plan.Add("IIS İstek Filtreleme'ye engel dizileri ekle: " + string.Join("  ", Ioc.MitigationSequences) + "  (önce IIS yapılandırma yedeği alınır)");
            if (o.UnblockIocs) plan.Add("Güvenlik duvarındaki NemesIISGuard IOC kurallarını KALDIR");
            if (o.BlockIocs) plan.Add("Güvenlik duvarında " + (Ioc.C2Ips.Length + Ioc.ScannerIps.Length) + " bilinen saldırgan adresini engelle (gelen: tümü, giden: " + Ioc.C2Ips.Length + " C2 adresi)");
            if (o.Quarantine) plan.Add("Kesin IOC eşleşen " + r.Findings.Count(f => f.Quarantinable && f.Path != null && File.Exists(f.Path)) + " dosyayı karantinaya TAŞI (silmez)");
            if (o.Patch || o.PatchAll) plan.Add("Windows Update üzerinden " + (o.PatchAll ? "bekleyen TÜM güvenlik güncellemelerini" : ".NET Framework güvenlik güncellemelerini") + " indir ve kur");
            if (o.RotateKeys) plan.Add("Otomatik üretilmiş ASP.NET machineKey'leri sil ve tüm uygulama havuzlarını geri dönüştür (etkin oturumlar düşer)");
            if (o.Reboot) plan.Add("Gerekiyorsa sunucuyu 60 saniye içinde YENİDEN BAŞLAT");
            P("Uygulanacak işlemler:", ConsoleColor.White);
            foreach (string s in plan) P("  - " + s);
            if (!o.Yes)
            {
                Console.Write(T("Devam etmek için EVET yazın: "));
                string ans = null;
                try { ans = Console.ReadLine(); } catch { }
                if (ans == null || ans.Trim().ToUpperInvariant() != "EVET")
                {
                    P("İptal edildi; hiçbir değişiklik yapılmadı.");
                    return r.ExitCode;
                }
            }
            EnsureBaseDir();
            Log("=== fix başladı (" + r.Host + "): " + string.Join(" | ", plan.ToArray()));
            bool reboot = false;
            if (o.Unmitigate) TryFix("unmitigate", delegate { FixUnmitigate(); });
            if (o.Mitigate) TryFix("mitigate", delegate { FixMitigate(); });
            if (o.UnblockIocs) TryFix("unblock-iocs", delegate { FixUnblockIocs(false); });
            if (o.BlockIocs) TryFix("block-iocs", delegate { FixBlockIocs(); });
            if (o.Quarantine) TryFix("quarantine", delegate { FixQuarantine(r); });
            if (o.Patch || o.PatchAll) TryFix("patch", delegate { reboot = FixPatch(o.PatchAll); });
            if (o.RotateKeys)
            {
                if (o.Patch || o.PatchAll)
                {
                    Quiet = true;
                    Report mid = Scan(o);
                    Quiet = q0;
                    TryFix("rotate-keys", delegate { FixRotateKeys(mid, o.Force); });
                }
                else TryFix("rotate-keys", delegate { FixRotateKeys(r, o.Force); });
            }

            Quiet = true;
            Report after = Scan(o);
            Quiet = q0;
            P("");
            P("İşlem sonrası durum:", ConsoleColor.White);
            PrintVerdictLines(after);
            if (!o.NoSave) SaveReport(after, o);
            WriteEventLog(after, "fix islemi uygulandi");
            Log("=== fix bitti: " + after.PatchVerdict + " / " + after.CompromiseVerdict);

            if (o.Reboot && (reboot || after.RebootPending || after.PatchVerdict == "YAMALI_YENIDEN_BASLATMA_BEKLIYOR"))
            {
                string outp;
                RunProc(Path.Combine(Sys32, "shutdown.exe"), "/r /t 60 /c \"NemesIISGuard: guvenlik guncellemesi sonrasi yeniden baslatma\"", out outp, 30000);
                Log("Sunucu 60 saniye içinde yeniden başlatılacak. İptal için: shutdown /a");
            }
            else if (reboot || after.RebootPending)
                P("DİKKAT: Yeniden başlatma bekliyor; yama, sunucu yeniden başlatılmadan etkin olmaz.", ConsoleColor.Yellow);
            return after.ExitCode;
        }

        // =====================================================================================
        //  Gozetim (watch) ve zamanlanmis gorev
        // =====================================================================================
        static string FKey(Finding f) { return f.Severity + "|" + f.Category + "|" + f.Title + "|" + f.Path; }

        static int CmdWatch(Options o)
        {
            bool stop = false;
            Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e) { e.Cancel = true; stop = true; };
            HashSet<string> seen = null;
            string lastVerdict = null;
            int rc = 0;
            bool q0 = Quiet;
            P("Gözetim kipi: her " + o.IntervalMin + " dakikada bir tarama yapılır, yalnızca değişiklikler bildirilir. Durdurmak için Ctrl+C.", ConsoleColor.Cyan);
            while (!stop)
            {
                Quiet = true;
                Report r = Scan(o);
                Quiet = q0;
                rc = r.ExitCode;
                string verdict = r.PatchVerdict + " / " + r.CompromiseVerdict;
                string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", Inv);
                if (seen == null)
                {
                    PrintReport(r);
                    WriteEventLog(r, "gozetim baslatildi");
                }
                else
                {
                    HashSet<string> prev = seen;
                    List<Finding> fresh = r.Findings.Where(f => !prev.Contains(FKey(f))).OrderByDescending(f => SevRank(f.Severity)).ToList();
                    if (verdict != lastVerdict)
                    {
                        P("[" + now + "] DURUM DEĞİŞTİ: " + lastVerdict + "  ->  " + verdict, ConsoleColor.White);
                        PrintVerdictLines(r);
                    }
                    if (fresh.Count == 0 && verdict == lastVerdict) P("[" + now + "] değişiklik yok (" + verdict + ")");
                    foreach (Finding f in fresh)
                    {
                        P("[" + now + "] YENİ [" + SevLabel(f.Severity).Trim() + "] (" + f.Category + ") " + f.Title, SevColor(f.Severity));
                        if (!string.IsNullOrEmpty(f.Path)) P("             " + Esc(f.Path));
                        if (!string.IsNullOrEmpty(f.Detail)) P("             " + Esc(f.Detail));
                    }
                    if (verdict != lastVerdict || fresh.Any(f => SevRank(f.Severity) >= 3))
                        WriteEventLog(r, "gozetim: yeni bulgu veya durum degisikligi");
                }
                if (!o.NoSave)
                {
                    Quiet = true;
                    SaveReport(r, o);
                    Quiet = q0;
                }
                seen = new HashSet<string>(r.Findings.Select(f => FKey(f)));
                lastVerdict = verdict;
                for (int i = 0; i < o.IntervalMin * 60 && !stop; i++) Thread.Sleep(1000);
            }
            return rc;
        }

        static int CmdInstallTask(Options o)
        {
            if (!IsAdmin()) { P("HATA: Zamanlanmış görev kurmak için yönetici yetkisi gerekir.", ConsoleColor.Red); return 5; }
            EnsureBaseDir();
            string instDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NemesIISGuard");
            string dest = Path.Combine(instDir, "NemesIISGuard.exe");
            Directory.CreateDirectory(instDir);
            if (!ExePath.Equals(dest, OIC)) File.Copy(ExePath, dest, true);
            string outDir = (o.OutDir ?? Path.Combine(BaseDir, "reports")).TrimEnd('\\');
            string tr = "\\\"" + dest + "\\\" scan --quiet --no-elevate --out \\\"" + outDir + "\\\"";
            string args = "/create /f /tn \"NemesIISGuard\" /sc minute /mo " + o.IntervalMin.ToString(Inv) + " /ru SYSTEM /rl HIGHEST /tr \"" + tr + "\"";
            string outp;
            int rc = RunProc(Path.Combine(Sys32, "schtasks.exe"), args, out outp, 60000);
            P(outp.Trim());
            if (rc != 0) { P("HATA: Görev oluşturulamadı (rc=" + rc + ").", ConsoleColor.Red); return 1; }
            P("Zamanlanmış görev kuruldu: 'NemesIISGuard', her " + o.IntervalMin + " dakikada bir, SYSTEM olarak.", ConsoleColor.Green);
            P("  Çalıştırılan dosya : " + dest);
            P("  Raporlar           : " + outDir + "\\" + Environment.MachineName + "_latest.json / .txt");
            P("  Olay günlüğü       : Application, kaynak 'NemesIISGuard' (1000 bilgi, 1001 uyarı, 1002 ele geçirilme belirtisi)");
            P("  Kaldırmak için     : NemesIISGuard.exe remove-task");
            return 0;
        }

        static int CmdRemoveTask()
        {
            if (!IsAdmin()) { P("HATA: Yönetici yetkisi gerekir.", ConsoleColor.Red); return 5; }
            string outp;
            int rc = RunProc(Path.Combine(Sys32, "schtasks.exe"), "/delete /f /tn \"NemesIISGuard\"", out outp, 60000);
            P(outp.Trim());
            return rc == 0 ? 0 : 1;
        }

        // =====================================================================================
        //  Filo ozeti ve anahtar uretimi
        // =====================================================================================
        static string DStr(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) && v != null ? Convert.ToString(v, Inv) : "";
        }

        static int CmdSummary(Options o)
        {
            string dir = o.SummaryDir ?? o.OutDir ?? Path.Combine(BaseDir, "reports");
            if (!Directory.Exists(dir)) { P("HATA: Klasör yok: " + dir, ConsoleColor.Red); return 3; }
            JavaScriptSerializer js = new JavaScriptSerializer();
            js.MaxJsonLength = int.MaxValue;
            Dictionary<string, Dictionary<string, object>> latest = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (string f in Directory.GetFiles(dir, "*.json", SearchOption.AllDirectories))
            {
                try
                {
                    Dictionary<string, object> d = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(f, Encoding.UTF8));
                    if (d == null || DStr(d, "Tool") != "NemesIISGuard" || DStr(d, "Host").Length == 0) continue;
                    Dictionary<string, object> cur;
                    string host = DStr(d, "Host");
                    if (!latest.TryGetValue(host, out cur) || string.CompareOrdinal(DStr(d, "ScanTimeUtc"), DStr(cur, "ScanTimeUtc")) > 0) latest[host] = d;
                }
                catch { }
            }
            if (latest.Count == 0) { P("Bu klasörde NemesIISGuard raporu bulunamadı: " + dir); return 3; }

            StringBuilder html = new StringBuilder();
            StringBuilder csv = new StringBuilder("Sunucu;YamaDurumu;SaldiriIzi;Kritik;Yuksek;Orta;SonTaramaUtc;IsletimSistemi\r\n");
            html.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>NemesIISGuard filo özeti</title><style>"
                + "body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1b1b}table{border-collapse:collapse;width:100%}"
                + "th,td{border:1px solid #ccc;padding:6px 10px;text-align:left;font-size:14px}th{background:#f0f0f0}"
                + ".bad{background:#f8d0d0}.warn{background:#fdeeba}.ok{background:#d6f0d6}</style></head><body>"
                + "<h2>NemesIIS (CVE-2026-142748) filo özeti</h2><p>Oluşturma: " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm", Inv) + " UTC &middot; "
                + latest.Count + " sunucu</p><table><tr><th>Sunucu</th><th>Yama durumu</th><th>Saldırı izi</th><th>Kritik</th><th>Yüksek</th><th>Orta</th><th>Son tarama (UTC)</th><th>İşletim sistemi</th></tr>");

            P("");
            P(" " + "SUNUCU".PadRight(18) + "YAMA".PadRight(36) + "SALDIRI İZİ".PadRight(26) + "K/Y/O".PadRight(10) + "SON TARAMA (UTC)", ConsoleColor.White);
            int worst = 0;
            foreach (KeyValuePair<string, Dictionary<string, object>> kv in latest.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                Dictionary<string, object> d = kv.Value;
                int k = 0, y = 0, m = 0;
                object fo;
                if (d.TryGetValue("Findings", out fo) && fo is IEnumerable)
                {
                    foreach (object x in (IEnumerable)fo)
                    {
                        Dictionary<string, object> fd = x as Dictionary<string, object>;
                        if (fd == null) continue;
                        string sv = DStr(fd, "Severity");
                        if (sv == "KRITIK") k++; else if (sv == "YUKSEK") y++; else if (sv == "ORTA") m++;
                    }
                }
                string pv = DStr(d, "PatchVerdict"), cv = DStr(d, "CompromiseVerdict");
                bool pBad = pv == "ZAFIYETLI" || pv == "DUZELTME_YOK";
                bool pOk = pv == "YAMALI" || pv.StartsWith("ETKILENMEZ", StringComparison.Ordinal);
                bool cBad = cv == "ELE_GECIRILME_BELIRTISI";
                bool cOk = cv == "BELIRTI_YOK";
                ConsoleColor col = (pBad || cBad) ? ConsoleColor.Red : (pOk && cOk) ? ConsoleColor.Green : ConsoleColor.Yellow;
                if (pBad || cBad) worst = Math.Max(worst, 2); else if (!(pOk && cOk)) worst = Math.Max(worst, 1);
                P(" " + Trunc(kv.Key, 16).PadRight(18) + pv.PadRight(36) + cv.PadRight(26) + (k + "/" + y + "/" + m).PadRight(10) + DStr(d, "ScanTimeUtc"), col);
                html.Append("<tr><td>" + WebUtility.HtmlEncode(kv.Key) + "</td><td class=\"" + (pBad ? "bad" : pOk ? "ok" : "warn") + "\">" + WebUtility.HtmlEncode(PatchText(pv))
                    + "</td><td class=\"" + (cBad ? "bad" : cOk ? "ok" : "warn") + "\">" + WebUtility.HtmlEncode(CompText(cv)) + "</td><td>" + k + "</td><td>" + y + "</td><td>" + m
                    + "</td><td>" + WebUtility.HtmlEncode(DStr(d, "ScanTimeUtc")) + "</td><td>" + WebUtility.HtmlEncode(DStr(d, "Os")) + "</td></tr>");
                csv.Append(kv.Key + ";" + pv + ";" + cv + ";" + k + ";" + y + ";" + m + ";" + DStr(d, "ScanTimeUtc") + ";" + DStr(d, "Os").Replace(';', ',') + "\r\n");
            }
            html.Append("</table><p>K/Y/O = kritik / yüksek / orta bulgu sayısı. Ayrıntı için ilgili sunucunun _latest.txt raporuna bakın.</p></body></html>");
            try
            {
                File.WriteAllText(Path.Combine(dir, "ozet.html"), html.ToString(), new UTF8Encoding(true));
                File.WriteAllText(Path.Combine(dir, "ozet.csv"), csv.ToString(), new UTF8Encoding(true));
                P("");
                P(" Özet dosyaları: " + Path.Combine(dir, "ozet.html") + "  ve  ozet.csv");
            }
            catch (Exception ex) { P("UYARI: Özet dosyaları yazılamadı: " + ex.Message, ConsoleColor.Yellow); }
            return worst;
        }

        static int CmdGenKey()
        {
            byte[] v = new byte[64], d = new byte[32];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(v);
                rng.GetBytes(d);
            }
            StringBuilder sv = new StringBuilder(), sd = new StringBuilder();
            foreach (byte b in v) sv.Append(b.ToString("X2", Inv));
            foreach (byte b in d) sd.Append(b.ToString("X2", Inv));
            Console.WriteLine("<machineKey validationKey=\"" + sv + "\" decryptionKey=\"" + sd + "\" validation=\"HMACSHA256\" decryption=\"AES\" />");
            Console.Error.WriteLine();
            Console.Error.WriteLine(T("Bu öğeyi web.config içinde <system.web> altına koyun (var olan <machineKey> öğesinin yerine)."));
            Console.Error.WriteLine(T("- Aynı anahtarı paylaşan TÜM sunuculara aynı anda uygulayın; aksi hâlde oturum/ViewState hataları olur."));
            Console.Error.WriteLine(T("- Değişiklik etkin oturumları sonlandırır; uygulama machineKey ile şifreleyip sakladığı veri tutuyorsa önce test edin."));
            Console.Error.WriteLine(T("- Bu çıktı gizlidir: komut geçmişinde, biletlerde veya e-postada bırakmayın."));
            return 0;
        }
    }
}
