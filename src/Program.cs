// NemesIISGuard - CVE-2026-142748 (NemesIIS) icin sunucu denetimi, iz arama ve duzeltme araci.
// Derleme: build.cmd (Windows ile gelen csc.exe, C# 5 / .NET Framework 4.5+). Dis bagimlilik yoktur.
// Sabit surum matrisi MSRC verisine dayanir; nemesiis.org ve offseq/nemesiis-check (MIT) ile capraz dogrulanmistir.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

[assembly: System.Reflection.AssemblyTitle("NemesIISGuard")]
[assembly: System.Reflection.AssemblyProduct("NemesIISGuard")]
[assembly: System.Reflection.AssemblyDescription("CVE-2026-142748 (NemesIIS) denetim, iz arama ve duzeltme araci")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.5")]

namespace NemesIISGuard
{
    class Options
    {
        public string Command = "scan";
        public DateTime Since = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        public string OutDir;
        public string SummaryDir;
        public string AppHost;
        public bool Quiet, Ascii, NoLogs, NoSave, CheckUpdates, Yes, Force, NoElevate, ElevatedChild, Json;
        public List<string> ExtraLogs = new List<string>();
        public List<string> ExtraWebroots = new List<string>();
        public List<string> ExtraTemps = new List<string>();
        public long MaxLogBytes = 8L * 1024 * 1024 * 1024;
        public int IntervalMin = 30;
        public bool Patch, PatchAll, Reboot, Mitigate, Unmitigate, RotateKeys, Quarantine, BlockIocs, UnblockIocs;
    }

    static partial class Program
    {
        public const string Ver = "1.0.0";
        static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        const StringComparison OIC = StringComparison.OrdinalIgnoreCase;
        static bool Quiet;
        static bool AsciiOut;
        static readonly StringBuilder TextLog = new StringBuilder();

        static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        static readonly string Sys32 = Environment.SystemDirectory;
        static readonly string ProgramDataDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        static readonly string BaseDir = Path.Combine(ProgramDataDir, "NemesIISGuard");
        static readonly string ExePath = System.Reflection.Assembly.GetExecutingAssembly().Location;

        [DllImport("kernel32.dll")]
        static extern uint GetConsoleProcessList(uint[] list, uint count);

        static int Main(string[] args)
        {
            Thread.CurrentThread.CurrentCulture = Inv;
            Thread.CurrentThread.CurrentUICulture = Inv;
            try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }

            Options o;
            try { o = ParseArgs(args); }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Hata: " + ex.Message);
                Console.Error.WriteLine("Yardim icin: NemesIISGuard.exe help");
                return 64;
            }
            Quiet = o.Quiet || o.Json;
            AsciiOut = o.Ascii;

            int rc = 0;
            bool pause = false;
            try
            {
                bool needsAdmin = o.Command == "scan" || o.Command == "fix" || o.Command == "watch"
                    || o.Command == "install-task" || o.Command == "remove-task";
                bool redirected = IsRedirected();
                if (needsAdmin && !IsAdmin() && !o.NoElevate && !o.ElevatedChild && Environment.UserInteractive && !redirected && !Quiet)
                {
                    int childRc;
                    if (TryRelaunchElevated(args, out childRc)) return childRc;
                    P("UYARI: Yönetici yetkisi verilmedi; kısıtlı kapsamla devam ediliyor.", ConsoleColor.Yellow);
                }
                pause = (o.ElevatedChild || OwnsConsole()) && !Quiet && !redirected && o.Command != "watch";

                switch (o.Command)
                {
                    case "scan": rc = CmdScan(o); break;
                    case "fix": rc = CmdFix(o); break;
                    case "watch": rc = CmdWatch(o); break;
                    case "install-task": rc = CmdInstallTask(o); break;
                    case "remove-task": rc = CmdRemoveTask(); break;
                    case "summary": rc = CmdSummary(o); break;
                    case "genkey": rc = CmdGenKey(); break;
                    case "version": Console.WriteLine("NemesIISGuard " + Ver + " (IOC verisi: " + Ioc.DataAsOf + ")"); break;
                    default: PrintHelp(); break;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Beklenmeyen hata: " + ex);
                rc = 70;
            }
            if (pause)
            {
                Console.WriteLine();
                Console.Write(T("Kapatmak için Enter'a basın..."));
                try { Console.ReadLine(); } catch { }
            }
            return rc;
        }

        // ---------------------------------------------------------------- arguman cozumleme
        static string Next(string[] a, ref int i)
        {
            if (i + 1 >= a.Length) throw new ArgumentException(a[i] + " bir deger ister.");
            i++;
            return a[i];
        }

        static Options ParseArgs(string[] a)
        {
            Options o = new Options();
            int i = 0;
            if (a.Length > 0 && !a[0].StartsWith("-", StringComparison.Ordinal) && a[0] != "/?")
            {
                o.Command = a[0].ToLowerInvariant();
                i = 1;
            }
            string[] known = { "scan", "fix", "watch", "install-task", "remove-task", "summary", "genkey", "help", "version" };
            if (Array.IndexOf(known, o.Command) < 0) throw new ArgumentException("Bilinmeyen komut: " + o.Command);

            for (; i < a.Length; i++)
            {
                string k = a[i].ToLowerInvariant();
                switch (k)
                {
                    case "-h": case "--help": case "/?": o.Command = "help"; break;
                    case "--since":
                        o.Since = DateTime.ParseExact(Next(a, ref i), "yyyy-MM-dd", Inv,
                            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
                        break;
                    case "--out": o.OutDir = Next(a, ref i); break;
                    case "--apphost": o.AppHost = Next(a, ref i); break;
                    case "--logs": o.ExtraLogs.Add(Next(a, ref i)); break;
                    case "--webroot": o.ExtraWebroots.Add(Next(a, ref i)); break;
                    case "--temp": o.ExtraTemps.Add(Next(a, ref i)); break;
                    case "--max-log-mb": o.MaxLogBytes = long.Parse(Next(a, ref i), Inv) * 1024 * 1024; break;
                    case "--interval": o.IntervalMin = Math.Max(1, Math.Min(1439, int.Parse(Next(a, ref i), Inv))); break;
                    case "--quiet": o.Quiet = true; break;
                    case "--json": o.Json = true; break;
                    case "--ascii": o.Ascii = true; break;
                    case "--no-logs": o.NoLogs = true; break;
                    case "--no-save": o.NoSave = true; break;
                    case "--no-elevate": o.NoElevate = true; break;
                    case "--elevated-child": o.ElevatedChild = true; break;
                    case "--check-updates": o.CheckUpdates = true; break;
                    case "--yes": o.Yes = true; break;
                    case "--force": o.Force = true; break;
                    case "--patch": o.Patch = true; break;
                    case "--patch-all": o.PatchAll = true; break;
                    case "--reboot": o.Reboot = true; break;
                    case "--mitigate": o.Mitigate = true; break;
                    case "--unmitigate": o.Unmitigate = true; break;
                    case "--rotate-keys": o.RotateKeys = true; break;
                    case "--quarantine": o.Quarantine = true; break;
                    case "--block-iocs": o.BlockIocs = true; break;
                    case "--unblock-iocs": o.UnblockIocs = true; break;
                    default:
                        if (o.Command == "summary" && o.SummaryDir == null && !k.StartsWith("-", StringComparison.Ordinal))
                        {
                            o.SummaryDir = a[i];
                            break;
                        }
                        throw new ArgumentException("Bilinmeyen seçenek: " + a[i]);
                }
            }
            return o;
        }

        static void PrintHelp()
        {
            string[] h = {
                "NemesIISGuard " + Ver + " - CVE-2026-142748 (NemesIIS) denetim / iz arama / düzeltme aracı",
                "Yama ve IOC verisi: " + Ioc.DataAsOf + " itibarıyla",
                "",
                "KULLANIM",
                "  NemesIISGuard.exe [scan] [seçenekler]      Salt-okunur durum taraması (varsayılan)",
                "  NemesIISGuard.exe fix <işlemler> [--yes]   Düzeltme işlemleri (yönetici gerekir)",
                "  NemesIISGuard.exe watch [--interval DK]    Sürekli gözetim; yalnızca yeni bulguları bildirir",
                "  NemesIISGuard.exe install-task [--interval DK] [--out KLASOR]   Zamanlanmış görev kur (SYSTEM)",
                "  NemesIISGuard.exe remove-task              Zamanlanmış görevi kaldır",
                "  NemesIISGuard.exe summary KLASOR           Toplanan JSON raporlarını tek tabloda özetle",
                "  NemesIISGuard.exe genkey                   Yeni <machineKey> üret (sunucu çiftlikleri için)",
                "",
                "TARAMA SEÇENEKLERİ",
                "  --since YYYY-AA-GG   İz arama başlangıcı (varsayılan 2026-12-01)",
                "  --out KLASOR         Rapor klasörü, UNC olabilir (varsayılan %ProgramData%\\NemesIISGuard\\reports)",
                "  --check-updates      Windows Update'ten eksik güncellemeleri sorgula (yavaş olabilir)",
                "  --logs KLASOR        Ek log klasörü (yinelenebilir)      --no-logs   log avını atla",
                "  --webroot KLASOR     Ek web kökü (yinelenebilir)",
                "  --temp KLASOR        Ek geçici klasör (yinelenebilir)",
                "  --max-log-mb N       Taranacak en fazla log boyutu (varsayılan 8192)",
                "  --apphost DOSYA      Çevrimdışı inceleme: verilen applicationHost.config dosyasını ayrıştır",
                "  --quiet  --json  --ascii  --no-save  --no-elevate",
                "",
                "DÜZELTME İŞLEMLERİ (fix)",
                "  --patch          Bekleyen .NET Framework güvenlik güncellemelerini Windows Update ile kur",
                "  --patch-all      Bekleyen tüm güvenlik güncellemelerini kur (iis2bleed için toplu güncelleme dâhil)",
                "  --reboot         Gerekiyorsa işlem sonunda 60 sn içinde yeniden başlat",
                "  --mitigate       IIS İstek Filtreleme'ye geçici engel dizileri ekle (yamanın yerini tutmaz)",
                "  --unmitigate     Bu dizileri kaldır",
                "  --rotate-keys    Otomatik ASP.NET machineKey'leri sil, havuzları geri dönüştür (yamadan SONRA)",
                "  --quarantine     Kesin IOC eşleşen dosyaları karantinaya taşı (silmez)",
                "  --block-iocs     Bilinen saldırgan IP'lerini Windows Güvenlik Duvarı'nda engelle",
                "  --unblock-iocs   Bu engel kurallarını kaldır",
                "  --yes            Onay sormadan uygula        --force   rotate-keys için yama denetimini atla",
                "",
                "ÇIKIŞ KODLARI",
                "  0 yamalı/etkilenmez   1 zafiyetli   2 düzeltme yok   3 bilinmiyor   4 yeniden başlatma bekliyor",
                "  10 ele geçirilme belirtisi (kritik)   11 şüpheli bulgu (yüksek)",
            };
            foreach (string s in h) Console.WriteLine(T(s));
        }

        // ---------------------------------------------------------------- cikti yardimcilari
        static string T(string s)
        {
            if (!AsciiOut || s == null) return s;
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                switch (c)
                {
                    case 'ı': sb.Append('i'); break;
                    case 'İ': sb.Append('I'); break;
                    case 'ş': sb.Append('s'); break;
                    case 'Ş': sb.Append('S'); break;
                    case 'ğ': sb.Append('g'); break;
                    case 'Ğ': sb.Append('G'); break;
                    case 'ü': sb.Append('u'); break;
                    case 'Ü': sb.Append('U'); break;
                    case 'ö': sb.Append('o'); break;
                    case 'Ö': sb.Append('O'); break;
                    case 'ç': sb.Append('c'); break;
                    case 'Ç': sb.Append('C'); break;
                    case 'â': sb.Append('a'); break;
                    case '≥': sb.Append(">="); break;
                    default: sb.Append(c > 126 ? '?' : c); break;
                }
            }
            return sb.ToString();
        }

        static void P(string s) { P(s, null); }

        static void P(string s, ConsoleColor? c)
        {
            s = T(s);
            TextLog.AppendLine(s);
            if (Quiet) return;
            if (c.HasValue)
            {
                ConsoleColor old = Console.ForegroundColor;
                Console.ForegroundColor = c.Value;
                Console.WriteLine(s);
                Console.ForegroundColor = old;
            }
            else Console.WriteLine(s);
        }

        static void Progress(string name)
        {
            if (Quiet) return;
            try { Console.Error.WriteLine(T("  [*] " + name + " denetleniyor...")); } catch { }
        }

        // Saldirgan kontrolundeki metni konsola guvenli bas (kontrol/ANSI karakterlerini etkisizlestir)
        static string Esc(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == (char)0x2028 || c == (char)0x2029 || c == (char)0x202e || c == (char)0x202d)
                    sb.Append("\\x").Append(((int)c).ToString("x2", Inv));
                else sb.Append(c);
            }
            return sb.ToString();
        }

        static string Trunc(string s, int n)
        {
            if (s == null) return "";
            return s.Length <= n ? s : s.Substring(0, n) + "...";
        }

        static string ToJson(object o)
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 64;
            return s.Serialize(o);
        }

        // ---------------------------------------------------------------- sistem yardimcilari
        static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        static bool IsRedirected()
        {
            try { return Console.IsOutputRedirected; } catch { return false; }
        }

        static bool OwnsConsole()
        {
            try { uint[] l = new uint[4]; return GetConsoleProcessList(l, 4) == 1; }
            catch { return false; }
        }

        static string QuoteArg(string a)
        {
            if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return a;
            StringBuilder sb = new StringBuilder("\"");
            int bs = 0;
            foreach (char c in a)
            {
                if (c == '\\') { bs++; continue; }
                if (c == '"') { sb.Append('\\', bs * 2 + 1); sb.Append('"'); bs = 0; continue; }
                sb.Append('\\', bs); bs = 0; sb.Append(c);
            }
            sb.Append('\\', bs * 2);
            sb.Append('"');
            return sb.ToString();
        }

        static bool TryRelaunchElevated(string[] args, out int rc)
        {
            rc = 0;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(ExePath);
                psi.Arguments = string.Join(" ", args.Select(QuoteArg).ToArray()) + " --elevated-child";
                psi.Verb = "runas";
                psi.UseShellExecute = true;
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit();
                    rc = p.ExitCode;
                }
                return true;
            }
            catch (System.ComponentModel.Win32Exception) { return false; }   // UAC reddedildi
        }

        static int RunProc(string exe, string args, out string output, int timeoutMs)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
            StringBuilder sb = new StringBuilder();
            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    lock (sb) output = sb.ToString();
                    return -1;
                }
                p.WaitForExit();
                lock (sb) output = sb.ToString();
                return p.ExitCode;
            }
        }

        static string ReadSmallText(string path, long maxBytes)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.Length > maxBytes) return null;
                    using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true)) return sr.ReadToEnd();
                }
            }
            catch { return null; }
        }

        static string Sha256(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256CryptoServiceProvider sha = new SHA256CryptoServiceProvider())
                {
                    byte[] h = sha.ComputeHash(fs);
                    StringBuilder sb = new StringBuilder(64);
                    foreach (byte b in h) sb.Append(b.ToString("x2", Inv));
                    return sb.ToString();
                }
            }
            catch { return null; }
        }

        static string[] SafeDirs(string parent, string pattern)
        {
            try { return Directory.Exists(parent) ? Directory.GetDirectories(parent, pattern) : new string[0]; }
            catch { return new string[0]; }
        }

        static string Expand(string s)
        {
            return string.IsNullOrEmpty(s) ? "" : Environment.ExpandEnvironmentVariables(s);
        }

        // Dizin agaci gezgini: erisim hatalarini yutar, yeniden ayristirma noktalarina (junction/symlink) girmez.
        static void Walk(string root, int maxDepth, int maxFiles, Action<FileInfo> onFile, Action<DirectoryInfo> onDir)
        {
            Stack<KeyValuePair<string, int>> st = new Stack<KeyValuePair<string, int>>();
            st.Push(new KeyValuePair<string, int>(root, 0));
            int count = 0;
            while (st.Count > 0)
            {
                KeyValuePair<string, int> cur = st.Pop();
                DirectoryInfo di;
                try { di = new DirectoryInfo(cur.Key); if (!di.Exists) continue; }
                catch { continue; }
                FileInfo[] files = null;
                try { files = di.GetFiles(); } catch { }
                if (files != null)
                {
                    foreach (FileInfo f in files)
                    {
                        if (++count > maxFiles) return;
                        try { onFile(f); } catch { }
                    }
                }
                if (cur.Value >= maxDepth) continue;
                DirectoryInfo[] dirs = null;
                try { dirs = di.GetDirectories(); } catch { }
                if (dirs == null) continue;
                foreach (DirectoryInfo d in dirs)
                {
                    try
                    {
                        if ((d.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (onDir != null) onDir(d);
                    }
                    catch { }
                    st.Push(new KeyValuePair<string, int>(d.FullName, cur.Value + 1));
                }
            }
        }

        static void AddF(Report r, string sev, string cat, string title, string detail, string path, bool quar)
        {
            Finding f = new Finding();
            f.Severity = sev; f.Category = cat; f.Title = title; f.Detail = detail; f.Path = path; f.Quarantinable = quar;
            r.Findings.Add(f);
        }

        static int SevRank(string s)
        {
            switch (s) { case "KRITIK": return 4; case "YUKSEK": return 3; case "ORTA": return 2; default: return 1; }
        }

        static string SevLabel(string s)
        {
            switch (s) { case "KRITIK": return "KRİTİK"; case "YUKSEK": return "YÜKSEK"; case "ORTA": return "ORTA  "; default: return "BİLGİ "; }
        }

        static ConsoleColor SevColor(string s)
        {
            switch (s)
            {
                case "KRITIK": return ConsoleColor.Red;
                case "YUKSEK": return ConsoleColor.Magenta;
                case "ORTA": return ConsoleColor.Yellow;
                default: return ConsoleColor.Gray;
            }
        }

        // ---------------------------------------------------------------- scan komutu
        static int CmdScan(Options o)
        {
            Report r = Scan(o);
            PrintReport(r);
            if (!o.NoSave) SaveReport(r, o);
            WriteEventLog(r, null);
            if (o.Json) Console.WriteLine(ToJson(r));
            return r.ExitCode;
        }

        static string PatchText(string v)
        {
            switch (v)
            {
                case "YAMALI": return "YAMALI";
                case "ZAFIYETLI": return "ZAFİYETLİ - YAMA EKSİK";
                case "DUZELTME_YOK": return "DÜZELTME YOK / DOĞRULANAMADI";
                case "YAMALI_YENIDEN_BASLATMA_BEKLIYOR": return "YAMA KURULU AMA YENİDEN BAŞLATMA BEKLİYOR (hâlâ açık)";
                case "ETKILENMEZ_IIS_YOK": return "ETKİLENMEZ (IIS kurulu değil)";
                case "ETKILENMEZ_ASPNET_YOK": return "ETKİLENMEZ (IIS var, ASP.NET etkin değil)";
                default: return "BİLİNMİYOR (veri okunamadı)";
            }
        }

        static ConsoleColor PatchColor(string v)
        {
            if (v == "YAMALI" || v.StartsWith("ETKILENMEZ", StringComparison.Ordinal)) return ConsoleColor.Green;
            if (v == "ZAFIYETLI" || v == "DUZELTME_YOK") return ConsoleColor.Red;
            return ConsoleColor.Yellow;
        }

        static string CompText(string v)
        {
            switch (v)
            {
                case "ELE_GECIRILME_BELIRTISI": return "ELE GEÇİRİLME BELİRTİSİ VAR (kritik gösterge)";
                case "SUPHELI": return "ŞÜPHELİ BULGU VAR (yüksek gösterge)";
                case "INCELENMELI": return "İNCELENMELİ (orta düzey gösterge)";
                default: return "BİLİNEN GÖSTERGE BULUNMADI (bu, temiz olduğunu kanıtlamaz)";
            }
        }

        static ConsoleColor CompColor(string v)
        {
            switch (v)
            {
                case "ELE_GECIRILME_BELIRTISI": return ConsoleColor.Red;
                case "SUPHELI": return ConsoleColor.Magenta;
                case "INCELENMELI": return ConsoleColor.Yellow;
                default: return ConsoleColor.Green;
            }
        }

        static void PrintVerdictLines(Report r)
        {
            P(" YAMA DURUMU : " + PatchText(r.PatchVerdict), PatchColor(r.PatchVerdict));
            P(" SALDIRI İZİ : " + CompText(r.CompromiseVerdict), CompColor(r.CompromiseVerdict));
        }

        static void PrintReport(Report r)
        {
            string line = new string('=', 78);
            P("");
            P(line, ConsoleColor.Cyan);
            P(" NemesIISGuard " + Ver + "  |  CVE-2026-142748 (NemesIIS) sunucu denetimi", ConsoleColor.Cyan);
            P(" Yama/IOC verisi: " + Ioc.DataAsOf + " itibarıyla", ConsoleColor.Cyan);
            P(line, ConsoleColor.Cyan);
            P(" Sunucu         : " + r.Host + (r.IsDomainController ? "   [ETKİ ALANI DENETLEYİCİSİ]" : ""));
            P(" İşletim sistemi: " + r.Os);
            P(" Tarama (UTC)   : " + r.ScanTimeUtc + "   (iz arama başlangıcı: " + r.Since + ")");
            P(" Son açılış     : " + (r.LastBootUtc ?? "?") + " UTC");
            if (r.Elevated) P(" Yönetici yetki : Evet");
            else P(" Yönetici yetki : HAYIR - kapsam eksik, yönetici olarak yeniden çalıştırın", ConsoleColor.Yellow);
            P(" IIS            : " + (r.IisInstalled ? "kurulu (sürüm " + (r.IisVersion ?? "?") + ")" : "kurulu değil")
                + "   ASP.NET: " + (r.AspNetEnabled ? "ETKİN [" + r.AspNetComponents + "; işleyici=" + r.AspNetHandlers + "]" : "etkin değil"));
            if (r.RelatedProducts.Count > 0)
                P(" İlgili ürünler : " + string.Join(", ", r.RelatedProducts.ToArray()) + "  (aynı zafiyetli kodu kullanır)", ConsoleColor.Yellow);
            P("");
            PrintVerdictLines(r);
            P("");

            P("[1] YAMA AYRINTISI", ConsoleColor.White);
            if (r.SystemWeb.Count == 0) P("    System.Web.dll bulunamadı.");
            foreach (DllInfo d in r.SystemWeb)
            {
                string st = d.Status == "YAMALI" ? "YAMALI      " : d.Status == "ZAFIYETLI" ? "ZAFİYETLİ   " : "DÜZELTME YOK";
                ConsoleColor c = d.Status == "YAMALI" ? ConsoleColor.Green : ConsoleColor.Red;
                P("    " + st + " " + d.Version.PadRight(16) + (d.FixedIn != null ? " (gereken ≥ " + d.FixedIn + ")" : " (bu yapı için düzeltme listelenmiyor)"), c);
                P("                 " + d.Path);
            }
            P("    Kurulu NemesIIS düzeltme KB'leri : " + (r.InstalledFixKbs.Length > 0 ? r.InstalledFixKbs : "(hiçbiri görünmüyor)"));
            P("    En son kurulan güncelleme        : " + (r.LatestHotfix.Length > 0 ? r.LatestHotfix : "?"));
            P("    Yeniden başlatma bekliyor        : " + (r.RebootPending ? "EVET" : "hayır"));
            foreach (LoadedInfo l in r.LoadedSystemWeb)
                P("    Çalışan w3wp PID " + l.Pid + ": System.Web " + l.Version + " -> " + l.Status,
                    l.Status == "YAMALI" ? ConsoleColor.Green : ConsoleColor.Yellow);
            P("    Geçici IIS engel dizileri        : " + (r.MitigationRequestFiltering ? "uygulanmış" : "uygulanmamış"));
            if (r.PendingUpdates.Count > 0)
            {
                P("    Windows Update'te bekleyen ilgili güncellemeler:");
                foreach (string u in r.PendingUpdates) P("      - " + u);
            }
            P("");

            if (r.Apps.Count > 0)
            {
                P("[2] IIS UYGULAMALARI", ConsoleColor.White);
                foreach (AppInfo a in r.Apps)
                {
                    P("    " + a.Site + a.App + "   [" + a.Bindings + "]");
                    P("       havuz=" + a.AppPool + " (" + a.Clr + ", " + a.Identity + ")  targetFramework=" + a.TargetFramework
                        + "  eski yol işleme=" + a.LegacyPathHandling + "  machineKey=" + a.MachineKey);
                    P("       " + a.PhysicalPath);
                }
                P("");
            }

            P("[3] BULGULAR", ConsoleColor.White);
            List<Finding> fs = r.Findings.OrderByDescending(f => SevRank(f.Severity)).ThenBy(f => f.Category).ToList();
            if (fs.Count == 0) P("    Bulgu yok.");
            foreach (Finding f in fs)
            {
                P("    [" + SevLabel(f.Severity) + "] (" + f.Category + ") " + f.Title, SevColor(f.Severity));
                if (!string.IsNullOrEmpty(f.Path)) P("             " + Esc(f.Path));
                if (!string.IsNullOrEmpty(f.Detail)) P("             " + Esc(f.Detail));
            }
            P("");

            if (r.Logs != null)
            {
                LogSummary s = r.Logs;
                P("[4] LOG AVI ÖZETİ", ConsoleColor.White);
                P("    Taranan: " + s.Files + " dosya, " + (s.Bytes / (1024 * 1024)) + " MB, " + s.Records + " kayıt"
                    + (s.ArchivesSkipped > 0 ? "  (sıkıştırılmış " + s.ArchivesSkipped + " dosya ATLANDI - açıp --logs ile verin)" : ""));
                P("    İstismar imzası: yüksek=" + s.High + " (IIS'e ulaşan: 200=" + s.HighIis200 + ", 500=" + s.HighIis500
                    + ", diğer=" + s.HighIisOther + "; http.sys reddetti=" + s.HighHttpErr + ")  orta=" + s.Medium + "  düşük=" + s.Low);
                P("    Bilinen IOC dosya adına istek: " + s.IocFileRequests + " (200 dönen: " + s.IocFileRequests200
                    + ")   Bilinen saldırgan IP kaydı: " + s.KnownBadIpRecords);
                if (s.FirstHitUtc != null) P("    İlk/son eşleşme (UTC): " + s.FirstHitUtc + "  ..  " + s.LastHitUtc);
                if (s.TopClients.Count > 0) P("    En çok istek atan istemciler: " + string.Join(", ", s.TopClients.ToArray()));
                if (s.TopRules.Count > 0) P("    Tetiklenen kurallar: " + string.Join(", ", s.TopRules.ToArray()));
                foreach (string x in s.Samples) P("      " + Esc(x));
                P("");
            }

            P("[5] YAPILMASI GEREKENLER", ConsoleColor.White);
            int n = 1;
            foreach (string a in r.Actions) P("    " + (n++) + ") " + a);
            if (r.Errors.Count > 0)
            {
                P("");
                P("[!] Tarama sırasında okunamayan/atlanan öğeler:", ConsoleColor.DarkYellow);
                foreach (string e in r.Errors) P("    - " + Esc(e), ConsoleColor.DarkYellow);
            }
            P(line, ConsoleColor.Cyan);
        }

        static string ReportDir(Options o)
        {
            if (o.OutDir != null) return o.OutDir;
            // Yonetici degilse ProgramData altina (korumali veri klasoru) yazma; kullanicinin kendi gecici klasorunu kullan
            return IsAdmin() ? Path.Combine(BaseDir, "reports") : Path.Combine(Path.Combine(Path.GetTempPath(), "NemesIISGuard"), "reports");
        }

        static void SaveReport(Report r, Options o)
        {
            string dir = ReportDir(o);
            try
            {
                if (dir.StartsWith(BaseDir, OIC)) EnsureBaseDir();
                Directory.CreateDirectory(dir);
                string json = ToJson(r);
                string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", Inv);
                File.WriteAllText(Path.Combine(dir, r.Host + "_" + stamp + ".json"), json, new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, r.Host + "_latest.json"), json, new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, r.Host + "_latest.txt"), TextLog.ToString(), new UTF8Encoding(true));
                P(" Rapor kaydedildi: " + Path.Combine(dir, r.Host + "_latest.json"));
            }
            catch (Exception ex)
            {
                P("UYARI: Rapor kaydedilemedi (" + dir + "): " + ex.Message, ConsoleColor.Yellow);
            }
        }

        // Olay gunlugu: izleme/RMM araclari Application gunlugunde "NemesIISGuard" kaynagini izleyebilir.
        // 1000 = bilgi, 1001 = uyari (zafiyetli/supheli), 1002 = hata (ele gecirilme belirtisi)
        static void WriteEventLog(Report r, string extra)
        {
            try
            {
                if (!IsAdmin()) return;
                const string src = "NemesIISGuard";
                if (!EventLog.SourceExists(src)) EventLog.CreateEventSource(src, "Application");
                EventLogEntryType t = EventLogEntryType.Information;
                int id = 1000;
                if (r.ExitCode == 10) { t = EventLogEntryType.Error; id = 1002; }
                else if (r.ExitCode != 0) { t = EventLogEntryType.Warning; id = 1001; }
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("NemesIIS (CVE-2026-142748) denetimi - " + r.Host);
                sb.AppendLine("Yama durumu: " + r.PatchVerdict);
                sb.AppendLine("Saldiri izi: " + r.CompromiseVerdict);
                if (extra != null) sb.AppendLine(extra);
                foreach (Finding f in r.Findings.Where(x => SevRank(x.Severity) >= 3).Take(20))
                    sb.AppendLine("[" + f.Severity + "] " + f.Title + (f.Path != null ? " | " + f.Path : ""));
                EventLog.WriteEntry(src, Trunc(sb.ToString(), 30000), t, id);
            }
            catch { }
        }
    }
}
