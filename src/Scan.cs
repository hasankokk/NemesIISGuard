using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace NemesIISGuard
{
    // Platform, yama ve yapilandirma denetimi
    static partial class Program
    {
        static readonly List<string> LogDirs = new List<string>();
        static readonly List<string> WebRoots = new List<string>();
        static bool AppHostRead;

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);

        [DllImport("psapi.dll", SetLastError = true)]
        static extern bool EnumProcessModulesEx(IntPtr hProcess, [Out] IntPtr[] modules, int cb, out int needed, uint filter);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetModuleFileNameEx(IntPtr hProcess, IntPtr hModule, StringBuilder name, int size);

        static readonly Regex RxSysWeb = new Regex(@"\\System\.Web(\.ni)?\.dll$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex RxExplicitKey = new Regex(
            @"<machineKey\b[^>]*\b(validationKey|decryptionKey)\s*=\s*""(?!AutoGenerate)[0-9A-Fa-f]{16,}",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
        static readonly Regex RxTargetFw = new Regex(
            @"<httpRuntime\b[^>]*\btargetFramework\s*=\s*""([^""]+)""",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
        static readonly Regex RxLegacyOff = new Regex(
            @"UseLegacyPathHandling\s*=\s*false|UseLegacyPathHandling""\s+value\s*=\s*""false",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        static RegistryKey Hklm64()
        {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        }

        static string Attr(XmlNode n, string name)
        {
            if (n == null || n.Attributes == null) return "";
            XmlAttribute a = n.Attributes[name];
            return a == null ? "" : a.Value;
        }

        static void Step(Report r, string name, Action a)
        {
            Progress(name);
            try { a(); }
            catch (Exception ex) { r.Errors.Add(name + ": " + ex.Message); }
        }

        static Report Scan(Options o)
        {
            TextLog.Length = 0;
            LogDirs.Clear();
            WebRoots.Clear();
            AppHostRead = false;

            Report r = new Report();
            r.ToolVersion = Ver;
            r.IocDataAsOf = Ioc.DataAsOf;
            r.Host = Environment.MachineName;
            r.ScanTimeUtc = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", Inv);
            r.Since = o.Since.ToString("yyyy-MM-dd", Inv);
            r.Elevated = IsAdmin();
            r.Is64BitProcess = Environment.Is64BitProcess;
            if (r.Elevated) { try { Process.EnterDebugMode(); } catch { } }
            if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
                r.Errors.Add("Araç 32 bit süreç olarak çalışıyor; kayıt defteri ve System32 yönlendirmesi sonuçları eksiltebilir.");

            Step(r, "İşletim sistemi", delegate { CollectOs(r); });
            Step(r, "IIS / ASP.NET yapısı", delegate { CollectIis(r, o); });
            Step(r, "System.Web sürümleri", delegate { CollectDlls(r); });
            Step(r, "Çalışan w3wp süreçleri", delegate { CollectLoaded(r); });
            Step(r, "Kurulu güncellemeler", delegate { CollectHotfixes(r); });
            if (o.CheckUpdates) Step(r, "Windows Update (bekleyen güncellemeler)", delegate { CollectPendingUpdates(r); });
            DecidePatch(r);

            if (!o.NoLogs) Step(r, "IIS ve HTTPERR logları", delegate { HuntLogs(r, o); });
            Step(r, "Geçici klasörler ve bilinen dosya izleri", delegate { HuntTempFiles(r, o); });
            Step(r, "Web kökleri (web shell)", delegate { HuntWebRoots(r, o); });
            Step(r, "Temporary ASP.NET Files", delegate { HuntAspNetTemp(r, o); });
            Step(r, "Zamanlanmış görevler", delegate { HuntTasks(r, o); });
            Step(r, "Otomatik başlatma kayıtları", delegate { HuntRunKeys(r); });
            Step(r, "Yerel hesaplar", delegate { HuntAccounts(r); });
            Step(r, "Defender dışlamaları", delegate { HuntDefender(r); });
            Step(r, "Çalışan süreçler", delegate { HuntProcesses(r); });
            Step(r, "Ağ bağlantıları", delegate { HuntConnections(r); });
            Step(r, "Yeni hizmet kurulumları", delegate { HuntServices(r, o); });

            DecideCompromise(r);
            BuildActions(r);
            return r;
        }

        // ---------------------------------------------------------------- isletim sistemi
        static void CollectOs(Report r)
        {
            using (RegistryKey b = Hklm64())
            using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            {
                if (k != null)
                {
                    int build;
                    int.TryParse(Convert.ToString(k.GetValue("CurrentBuildNumber"), Inv), out build);
                    r.OsBuild = build;
                    object ubr = k.GetValue("UBR");
                    r.OsUbr = ubr is int ? (int)ubr : 0;
                    r.OsInstallType = Convert.ToString(k.GetValue("InstallationType"), Inv);
                    string disp = Convert.ToString(k.GetValue("DisplayVersion"), Inv);
                    r.Os = Convert.ToString(k.GetValue("ProductName"), Inv) + (string.IsNullOrEmpty(disp) ? "" : " " + disp)
                        + " (build " + build + "." + r.OsUbr + ")";
                }
            }
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Caption, LastBootUpTime, ProductType FROM Win32_OperatingSystem"))
                {
                    foreach (ManagementObject mo in s.Get())
                    {
                        string cap = Convert.ToString(mo["Caption"], Inv);
                        if (!string.IsNullOrEmpty(cap)) r.Os = cap.Trim() + " (build " + r.OsBuild + "." + r.OsUbr + ")";
                        string lb = Convert.ToString(mo["LastBootUpTime"], Inv);
                        if (!string.IsNullOrEmpty(lb))
                            r.LastBootUtc = ManagementDateTimeConverter.ToDateTime(lb).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", Inv);
                        object pt = mo["ProductType"];
                        if (pt != null && Convert.ToInt32(pt, Inv) == 2) r.IsDomainController = true;
                    }
                }
            }
            catch (Exception ex) { r.Errors.Add("WMI işletim sistemi bilgisi okunamadı: " + ex.Message); }
        }

        // ---------------------------------------------------------------- IIS / ASP.NET
        static void CollectIis(Report r, Options o)
        {
            using (RegistryKey b = Hklm64())
            {
                using (RegistryKey k = b.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\W3SVC")) r.IisInstalled = k != null;
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\InetStp"))
                {
                    if (k != null)
                        r.IisVersion = Convert.ToString(k.GetValue("MajorVersion"), Inv) + "." + Convert.ToString(k.GetValue("MinorVersion"), Inv);
                }
                List<string> comps = new List<string>();
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\InetStp\Components"))
                {
                    if (k != null)
                    {
                        foreach (string n in new[] { "ASPNET45", "ASPNET", "NetFxExtensibility45", "NetFxExtensibility" })
                        {
                            object v = k.GetValue(n);
                            if (v is int && (int)v == 1) comps.Add(n);
                        }
                    }
                }
                r.AspNetComponents = string.Join(",", comps.ToArray());

                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\ExchangeServer\v15\Setup"))
                    if (k != null) r.RelatedProducts.Add("Exchange Server");
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0"))
                    if (k != null) r.RelatedProducts.Add("SharePoint");
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\15.0"))
                    if (k != null && !r.RelatedProducts.Contains("SharePoint")) r.RelatedProducts.Add("SharePoint");
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Update Services\Server\Setup"))
                    if (k != null) r.RelatedProducts.Add("WSUS");
            }
            if (Directory.Exists(Path.Combine(WinDir, @"Web\RDWeb"))) r.RelatedProducts.Add("RD Web Access");
            if (r.RelatedProducts.Count > 0)
                AddF(r, "BILGI", "YAPI", "Sunucuda ASP.NET tabanlı Microsoft ürünü var: " + string.Join(", ", r.RelatedProducts.ToArray()),
                    "Bu ürünler aynı zafiyetli çalışma zamanını kullanır; .NET Framework güncellemesi bunlar için de gereklidir. Ürüne özgü üretici duyurularını da izleyin.", null, false);

            string ahc = o.AppHost ?? Path.Combine(Sys32, @"inetsrv\config\applicationHost.config");
            if (o.AppHost != null) r.IisInstalled = true;   // cevrimdisi inceleme
            if (File.Exists(ahc))
            {
                try { ParseAppHost(r, ahc); AppHostRead = true; }
                catch (Exception ex) { r.Errors.Add("applicationHost.config okunamadı (yönetici gerekir): " + ex.Message); }
            }
            r.AspNetEnabled = r.IisInstalled && (r.AspNetComponents.Length > 0 || r.AspNetHandlers > 0);
            CheckMachineLevelKeys(r);
        }

        static void ParseAppHost(Report r, string path)
        {
            XmlDocument doc = new XmlDocument();
            doc.XmlResolver = null;
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                doc.Load(fs);

            int handlers = 0;
            foreach (XmlNode n in doc.SelectNodes("//handlers/add"))
            {
                if (Attr(n, "type").StartsWith("System.Web.UI.PageHandlerFactory", OIC) || Attr(n, "scriptProcessor").EndsWith("aspnet_isapi.dll", OIC))
                    handlers++;
            }
            r.AspNetHandlers = handlers;

            HashSet<string> seqs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (XmlNode n in doc.SelectNodes("//requestFiltering/denyUrlSequences/add")) seqs.Add(Attr(n, "sequence"));
            r.MitigationRequestFiltering = Ioc.MitigationSequences.All(seqs.Contains);

            // Uygulama havuzlari
            Dictionary<string, string[]> pools = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            XmlNode defaults = doc.SelectSingleNode("/configuration/system.applicationHost/applicationPools/applicationPoolDefaults");
            string defClr = defaults != null && defaults.Attributes != null && defaults.Attributes["managedRuntimeVersion"] != null
                ? Attr(defaults, "managedRuntimeVersion") : "v4.0";
            XmlNode defPm = defaults != null ? defaults.SelectSingleNode("processModel") : null;
            string defId = Attr(defPm, "identityType").Length > 0 ? Attr(defPm, "identityType") : "ApplicationPoolIdentity";
            foreach (XmlNode p in doc.SelectNodes("/configuration/system.applicationHost/applicationPools/add"))
            {
                string clr = p.Attributes != null && p.Attributes["managedRuntimeVersion"] != null ? Attr(p, "managedRuntimeVersion") : defClr;
                XmlNode pm = p.SelectSingleNode("processModel");
                string id = Attr(pm, "identityType").Length > 0 ? Attr(pm, "identityType") : defId;
                if (id == "SpecificUser") id = "SpecificUser:" + Attr(pm, "userName");
                pools[Attr(p, "name")] = new[] { clr.Length == 0 ? "yönetilen kod yok" : clr, id };
            }

            // Siteler ve uygulamalar
            XmlNode sitesNode = doc.SelectSingleNode("/configuration/system.applicationHost/sites");
            if (sitesNode == null) return;
            string defPool = "DefaultAppPool";
            XmlNode appDef = sitesNode.SelectSingleNode("applicationDefaults");
            if (Attr(appDef, "applicationPool").Length > 0) defPool = Attr(appDef, "applicationPool");
            XmlNode defLog = sitesNode.SelectSingleNode("siteDefaults/logFile");
            if (Attr(defLog, "directory").Length > 0) LogDirs.Add(Expand(Attr(defLog, "directory")));

            foreach (XmlNode s in sitesNode.SelectNodes("site"))
            {
                string name = Attr(s, "name");
                List<string> binds = new List<string>();
                foreach (XmlNode bnd in s.SelectNodes("bindings/binding"))
                    binds.Add(Attr(bnd, "protocol") + "/" + Attr(bnd, "bindingInformation"));
                XmlNode lf = s.SelectSingleNode("logFile");
                if (Attr(lf, "directory").Length > 0) LogDirs.Add(Expand(Attr(lf, "directory")));
                string sitePool = defPool;
                XmlNode sad = s.SelectSingleNode("applicationDefaults");
                if (Attr(sad, "applicationPool").Length > 0) sitePool = Attr(sad, "applicationPool");

                foreach (XmlNode a in s.SelectNodes("application"))
                {
                    AppInfo ai = new AppInfo();
                    ai.Site = name;
                    ai.App = Attr(a, "path");
                    ai.Bindings = string.Join(";", binds.ToArray());
                    ai.AppPool = Attr(a, "applicationPool").Length > 0 ? Attr(a, "applicationPool") : sitePool;
                    string[] pi;
                    if (pools.TryGetValue(ai.AppPool, out pi)) { ai.Clr = pi[0]; ai.Identity = pi[1]; }
                    else { ai.Clr = "?"; ai.Identity = "?"; }
                    ai.PhysicalPath = "";
                    foreach (XmlNode vd in a.SelectNodes("virtualDirectory"))
                    {
                        string pp = Expand(Attr(vd, "physicalPath"));
                        if (pp.Length == 0) continue;
                        WebRoots.Add(pp);
                        if (Attr(vd, "path") == "/") ai.PhysicalPath = pp;
                    }
                    AnalyzeWebConfig(r, ai);
                    if (ai.Identity != null && ai.Identity.Equals("LocalSystem", OIC))
                        AddF(r, "ORTA", "YAPI", "Uygulama havuzu LocalSystem olarak çalışıyor: " + ai.AppPool,
                            "İstismar hâlinde saldırgan doğrudan SYSTEM yetkisi alır. En az yetkili kimliğe (ApplicationPoolIdentity) geçin; olay sürerken kimlik değiştirmeyin.", null, false);
                    r.Apps.Add(ai);
                }
            }
        }

        static bool VersionBelow(string v, string min)
        {
            Version a, b;
            if (!Version.TryParse(v, out a) || !Version.TryParse(min, out b)) return true;
            return a < b;
        }

        static void AnalyzeWebConfig(Report r, AppInfo ai)
        {
            ai.TargetFramework = "?";
            ai.LegacyPathHandling = "?";
            ai.MachineKey = "otomatik";
            if (string.IsNullOrEmpty(ai.PhysicalPath)) return;
            string wc = Path.Combine(ai.PhysicalPath, "web.config");
            if (!File.Exists(wc))
            {
                ai.TargetFramework = "(web.config yok)";
                ai.LegacyPathHandling = "muhtemelen AÇIK";
                return;
            }
            string text = ReadSmallText(wc, 8 * 1024 * 1024);
            if (text == null) { ai.TargetFramework = "(okunamadı)"; return; }
            Match m = RxTargetFw.Match(text);
            ai.TargetFramework = m.Success ? m.Groups[1].Value : "(belirtilmemiş)";
            bool legacy = !m.Success || VersionBelow(m.Groups[1].Value, "4.6.2");
            if (RxLegacyOff.IsMatch(text)) legacy = false;
            ai.LegacyPathHandling = legacy ? "muhtemelen AÇIK" : "kapalı";
            if (RxExplicitKey.IsMatch(text))
            {
                ai.MachineKey = "SABİT (web.config)";
                AddF(r, "BILGI", "YAPI", "Sabit machineKey kullanan uygulama: " + ai.Site + ai.App,
                    "Anahtar sızdıysa yama tek başına yetmez: 'genkey' ile yenisini üretip bu anahtarı paylaşan TÜM sunuculara aynı anda uygulayın.", wc, false);
            }
            else if (text.IndexOf("configProtectionProvider", OIC) >= 0 && text.IndexOf("<machineKey", OIC) >= 0)
                ai.MachineKey = "şifreli bölüm (elle doğrulayın)";
        }

        static void CheckMachineLevelKeys(Report r)
        {
            foreach (string fw in new[] { "Framework64", "Framework" })
                foreach (string v in new[] { "v4.0.30319", "v2.0.50727" })
                    foreach (string f in new[] { "web.config", "machine.config" })
                    {
                        string p = Path.Combine(Path.Combine(Path.Combine(Path.Combine(Path.Combine(WinDir, "Microsoft.NET"), fw), v), "Config"), f);
                        if (!File.Exists(p)) continue;
                        string t = ReadSmallText(p, 8 * 1024 * 1024);
                        if (t != null && RxExplicitKey.IsMatch(t))
                            AddF(r, "ORTA", "YAPI", "Makine düzeyinde SABİT machineKey tanımlı",
                                "Bu anahtar sunucudaki tüm uygulamaları etkiler; sızma şüphesinde değiştirilmelidir.", p, false);
                    }
        }

        // ---------------------------------------------------------------- System.Web surumleri
        // MSRC duzeltme satirlari: [0] .NET 3.5 (CLR2), [1] 4.6.2-4.7.2, [2] 4.8, [3] 4.8.1. Satir yoksa duzeltme yoktur.
        static string FixedBuild(Version v, int osBuild)
        {
            string[] row = null;
            switch (osBuild)
            {
                case 14393: row = new[] { "2.0.50727.8990", "4.7.4152.0", "4.8.4813.0", null }; break;
                case 17763: row = new[] { "2.0.50727.9077", "4.7.4152.0", "4.8.4813.0", null }; break;
                case 19044:
                case 19045:
                case 20348: row = new[] { "2.0.50727.9192", null, "4.8.4813.0", "4.8.9366.0" }; break;
                case 22631:
                case 26100:
                case 26200:
                case 28000: row = new[] { "2.0.50727.9192", null, null, "4.8.9366.0" }; break;
                case 26300: row = new[] { "2.0.50727.9192", null, null, "4.8.10011.0" }; break;
            }
            if (row == null) return null;
            int i = -1;
            if (v.Major == 2) i = 0;
            else if (v.Major == 4 && (v.Minor == 6 || v.Minor == 7)) i = 1;
            else if (v.Major == 4 && v.Minor == 8)
            {
                // 4.8 dosya yapilari 9000'in altinda, 4.8.1 9000'den itibaren; 10000+ yalnizca 26H2 servis hatti
                if (v.Build < 9000) i = 2;
                else if (v.Build < 10000 || osBuild == 26300) i = 3;
            }
            return i < 0 ? null : row[i];
        }

        static void CollectDlls(Report r)
        {
            List<string> paths = new List<string>();
            string net = Path.Combine(WinDir, "Microsoft.NET");
            foreach (string fw in SafeDirs(net, "Framework*"))
                foreach (string v in SafeDirs(fw, "v*"))
                    paths.Add(Path.Combine(v, "System.Web.dll"));
            foreach (string gac in SafeDirs(Path.Combine(net, "assembly"), "GAC_*"))
                foreach (string v in SafeDirs(Path.Combine(gac, "System.Web"), "*"))
                    paths.Add(Path.Combine(v, "System.Web.dll"));
            foreach (string gac in SafeDirs(Path.Combine(WinDir, "assembly"), "GAC_*"))
                foreach (string v in SafeDirs(Path.Combine(gac, "System.Web"), "*"))
                    paths.Add(Path.Combine(v, "System.Web.dll"));

            foreach (string p in paths)
            {
                if (!File.Exists(p)) continue;
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(p);
                Version ver = new Version(vi.FileMajorPart, vi.FileMinorPart, vi.FileBuildPart, vi.FilePrivatePart);
                DllInfo d = new DllInfo();
                d.Path = p;
                d.Version = ver.ToString();
                d.FixedIn = FixedBuild(ver, r.OsBuild);
                d.Status = d.FixedIn == null ? "DUZELTME_YOK" : (ver >= new Version(d.FixedIn) ? "YAMALI" : "ZAFIYETLI");
                r.SystemWeb.Add(d);
            }
        }

        static List<string> ModulePaths(int pid)
        {
            IntPtr h = OpenProcess(0x0410, false, pid);   // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
            if (h == IntPtr.Zero) return null;
            try
            {
                IntPtr[] mods = new IntPtr[4096];
                int needed;
                if (!EnumProcessModulesEx(h, mods, mods.Length * IntPtr.Size, out needed, 0x03)) return null;   // LIST_MODULES_ALL
                int n = Math.Min(needed / IntPtr.Size, mods.Length);
                List<string> l = new List<string>();
                StringBuilder sb = new StringBuilder(1024);
                for (int i = 0; i < n; i++)
                {
                    sb.Length = 0;
                    if (GetModuleFileNameEx(h, mods[i], sb, sb.Capacity) > 0) l.Add(sb.ToString());
                }
                return l;
            }
            finally { CloseHandle(h); }
        }

        // Eski System.Web, w3wp yeniden baslayana kadar bellekte kalir: diskte yamali olmak yetmez.
        static void CollectLoaded(Report r)
        {
            foreach (Process p in Process.GetProcessesByName("w3wp"))
            {
                using (p)
                {
                    List<string> mods = null;
                    try { mods = ModulePaths(p.Id); } catch { }
                    if (mods == null || mods.Count == 0)
                    {
                        LoadedInfo u = new LoadedInfo();
                        u.Pid = p.Id; u.Version = "?"; u.Status = "OKUNAMADI";
                        r.LoadedSystemWeb.Add(u);
                        continue;
                    }
                    foreach (string m in mods)
                    {
                        if (!RxSysWeb.IsMatch(m)) continue;
                        LoadedInfo li = new LoadedInfo();
                        li.Pid = p.Id; li.Path = m;
                        try
                        {
                            FileVersionInfo vi = FileVersionInfo.GetVersionInfo(m);
                            Version ver = new Version(vi.FileMajorPart, vi.FileMinorPart, vi.FileBuildPart, vi.FilePrivatePart);
                            li.Version = ver.ToString();
                            string fix = FixedBuild(ver, r.OsBuild);
                            li.Status = fix == null ? "DUZELTME_YOK" : (ver >= new Version(fix) ? "YAMALI" : "ESKI_SURUM_YUKLU");
                        }
                        catch { li.Version = "?"; li.Status = "OKUNAMADI"; }
                        r.LoadedSystemWeb.Add(li);
                    }
                }
            }
        }

        static bool TryParseQfeDate(string s, out DateTime dt)
        {
            dt = DateTime.MinValue;
            if (string.IsNullOrEmpty(s)) return false;
            if (DateTime.TryParse(s, CultureInfo.GetCultureInfo("en-US"), DateTimeStyles.None, out dt)) return true;
            if (DateTime.TryParseExact(s, "yyyyMMdd", Inv, DateTimeStyles.None, out dt)) return true;
            long ft;
            if (s.Length == 16 && long.TryParse(s, NumberStyles.HexNumber, Inv, out ft))
            {
                try { dt = DateTime.FromFileTimeUtc(ft); return true; } catch { }
            }
            return false;
        }

        static DateTime LatestHotfixDate = DateTime.MinValue;

        static void CollectHotfixes(Report r)
        {
            using (RegistryKey b = Hklm64())
            {
                bool cbs, wu;
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) cbs = k != null;
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) wu = k != null;
                r.RebootPending = cbs || wu;
            }
            LatestHotfixDate = DateTime.MinValue;
            List<string> fix = new List<string>();
            string latestId = "";
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
            {
                foreach (ManagementObject mo in s.Get())
                {
                    string id = Convert.ToString(mo["HotFixID"], Inv).Trim();
                    DateTime dt;
                    bool ok = TryParseQfeDate(Convert.ToString(mo["InstalledOn"], Inv).Trim(), out dt);
                    if (Ioc.FixKbs.Contains(id, StringComparer.OrdinalIgnoreCase))
                        fix.Add(id + (ok ? " (" + dt.ToString("yyyy-MM-dd", Inv) + ")" : ""));
                    if (ok && dt > LatestHotfixDate) { LatestHotfixDate = dt; latestId = id; }
                }
            }
            r.InstalledFixKbs = string.Join(", ", fix.ToArray());
            if (LatestHotfixDate > DateTime.MinValue) r.LatestHotfix = latestId + " (" + LatestHotfixDate.ToString("yyyy-MM-dd", Inv) + ")";
        }

        // ---------------------------------------------------------------- yama karari
        static void DecidePatch(Report r)
        {
            bool anyVuln = r.SystemWeb.Any(d => d.Status == "ZAFIYETLI");
            bool anyNoFix = r.SystemWeb.Any(d => d.Status == "DUZELTME_YOK");
            bool stale = r.LoadedSystemWeb.Any(l => l.Status == "ESKI_SURUM_YUKLU");
            bool legacyOs = r.OsBuild > 0 && r.OsBuild <= 9600;
            string vulnList = string.Join("; ", r.SystemWeb.Where(d => d.Status == "ZAFIYETLI")
                .Select(d => d.Version + " < " + d.FixedIn).Distinct().ToArray());

            if (!r.IisInstalled) r.PatchVerdict = "ETKILENMEZ_IIS_YOK";
            else if (!r.AspNetEnabled && !AppHostRead && r.AspNetComponents.Length == 0) r.PatchVerdict = "BILINMIYOR";
            else if (!r.AspNetEnabled) r.PatchVerdict = "ETKILENMEZ_ASPNET_YOK";
            else if (r.OsBuild == 0 || r.SystemWeb.Count == 0) r.PatchVerdict = "BILINMIYOR";
            else if (anyVuln) r.PatchVerdict = "ZAFIYETLI";
            else if (anyNoFix) r.PatchVerdict = "DUZELTME_YOK";
            else if (r.RebootPending || stale) r.PatchVerdict = "YAMALI_YENIDEN_BASLATMA_BEKLIYOR";
            else if (r.LoadedSystemWeb.Any(l => l.Status == "OKUNAMADI")) r.PatchVerdict = "BILINMIYOR";
            else r.PatchVerdict = "YAMALI";

            bool exposed = r.IisInstalled && r.AspNetEnabled;
            switch (r.PatchVerdict)
            {
                case "ZAFIYETLI":
                    AddF(r, "KRITIK", "YAMA", "YAMA EKSİK: System.Web.dll düzeltilmiş sürümün altında (" + vulnList + ")",
                        "Bu sunucu tek bir HTTP isteğiyle, kimlik doğrulamasız uzaktan kod çalıştırmaya açık. Beklenen güncelleme: " + Ioc.KbHint(r.OsBuild), null, false);
                    break;
                case "DUZELTME_YOK":
                    if (legacyOs)
                        AddF(r, "KRITIK", "YAMA", "Bu Windows sürümü için Microsoft düzeltme YAYIMLAMADI (Server 2012 / 2012 R2 veya daha eski)",
                            "Sunucuyu internetten yalıtın ya da desteklenen bir sürüme taşıyın; geçici olarak WAF/IP kısıtlaması uygulayın.", null, false);
                    else
                        AddF(r, "YUKSEK", "YAMA", "Bu Windows yapısı / .NET sürümü için düzeltme tablosunda satır yok",
                            "Desteklenmeyen bir .NET Framework hattı (örn. 4.0-4.6.1, ya da Server 2016/2019 üzerinde 4.8.1) veya tablo dışı bir Windows yapısı olabilir. MSRC'den (CVE-2026-142748) doğrulayın.", null, false);
                    break;
                case "YAMALI_YENIDEN_BASLATMA_BEKLIYOR":
                    AddF(r, "YUKSEK", "YAMA", "Yama diskte ama etkin değil: " + (stale ? "çalışan w3wp hâlâ eski System.Web'i kullanıyor" : "yeniden başlatma bekliyor"),
                        "Sunucu yeniden başlatılana kadar AÇIK kalır. Yük dengeleyici arkasındaki her düğümü yeniden başlatın.", null, false);
                    break;
                case "BILINMIYOR":
                    AddF(r, "ORTA", "YAMA", "Yama durumu belirlenemedi", "Aracı yönetici olarak yeniden çalıştırın.", null, false);
                    break;
            }
            if (!exposed && anyVuln)
                AddF(r, "BILGI", "YAMA", "IIS/ASP.NET etkin değil, ancak .NET Framework güncellemesi eksik (" + vulnList + ")",
                    "Şu an HTTP üzerinden erişilebilir zafiyetli yol yok; yine de güncelleyin. Rol sonradan eklenirse sunucu açık hâle gelir.", null, false);
            if (r.IisInstalled && LatestHotfixDate > DateTime.MinValue && LatestHotfixDate < new DateTime(2026, 12, 8))
                AddF(r, "ORTA", "YAMA", "8 Aralık 2026 veya sonrasına ait kurulu güncelleme görünmüyor",
                    "Aralık 2026 Windows toplu güncellemesi de gerekli: CVE-2026-145705 ('iis2bleed', HTTP.sys) web.config ve machineKey sızdırabilir ve .NET güncellemesiyle KAPANMAZ.", null, false);
            if (exposed && r.Apps.Any(a => a.LegacyPathHandling != null && a.LegacyPathHandling.StartsWith("muhtemelen", StringComparison.Ordinal)))
                AddF(r, "BILGI", "YAPI", "Bir veya daha fazla uygulamada eski yol işleme (legacy path handling) muhtemelen açık",
                    "İstismar için bunun gerekli olduğu düşünülüyor. httpRuntime targetFramework >= 4.6.2 bunu varsayılan olarak kapatır; bu bir derinlemesine savunma adımıdır, düzeltme değildir ve test edilmeden uygulanmamalıdır.", null, false);
        }

        static void DecideCompromise(Report r)
        {
            int max = 0;
            foreach (Finding f in r.Findings)
                if (f.Category.StartsWith("IOC", StringComparison.Ordinal)) max = Math.Max(max, SevRank(f.Severity));
            r.CompromiseVerdict = max >= 4 ? "ELE_GECIRILME_BELIRTISI" : max == 3 ? "SUPHELI" : max == 2 ? "INCELENMELI" : "BELIRTI_YOK";

            if (max >= 4) r.ExitCode = 10;
            else if (max == 3) r.ExitCode = 11;
            else
            {
                switch (r.PatchVerdict)
                {
                    case "ZAFIYETLI": r.ExitCode = 1; break;
                    case "DUZELTME_YOK": r.ExitCode = 2; break;
                    case "BILINMIYOR": r.ExitCode = 3; break;
                    case "YAMALI_YENIDEN_BASLATMA_BEKLIYOR": r.ExitCode = 4; break;
                    default: r.ExitCode = 0; break;
                }
            }
        }

        static void BuildActions(Report r)
        {
            List<string> a = r.Actions;
            bool exposed = r.IisInstalled && r.AspNetEnabled;
            bool ioc = r.CompromiseVerdict == "ELE_GECIRILME_BELIRTISI" || r.CompromiseVerdict == "SUPHELI";

            if (ioc)
            {
                a.Add("ÖNCE YALITIN: Sunucuyu ağdan ayırın (yalnızca yönetim erişimi kalsın). Yeniden başlatmadan ÖNCE kanıtları saklayın: IIS ve HTTPERR logları, C:\\Windows\\Temp\\o_*.txt, 'Temporary ASP.NET Files' klasörü.");
                a.Add("Bulguları elle doğrulayın. Keşif komutlarının ötesinde etkinlik (web shell, yeni hesap, zamanlanmış görev, indirilen dosya) varsa sunucuyu 8 Aralık 2026 öncesi temiz yedekten yeniden kurun ve hizmete almadan önce yamalayın.");
                a.Add("Sırları değiştirin: uygulama havuzu/hizmet hesabı parolaları, bağlantı dizeleri, API ve bulut anahtarları, sertifika özel anahtarları."
                    + (r.IsDomainController ? " ETKİ ALANI DENETLEYİCİSİ: tüm etki alanı kimlik bilgilerini açığa çıkmış sayın." : ""));
            }
            switch (r.PatchVerdict)
            {
                case "ZAFIYETLI":
                    a.Add("HEMEN YAMALAYIN: 8 Aralık 2026 .NET Framework güvenlik güncellemesini kurun -> " + Ioc.KbHint(r.OsBuild)
                        + ".  Komut: NemesIISGuard.exe fix --patch-all --reboot");
                    a.Add("Yama kurulana kadar: sunucuyu internetten kısıtlayın (VPN/IP izin listesi) veya WAF kuralı uygulayın; ek katman için: NemesIISGuard.exe fix --mitigate --block-iocs");
                    break;
                case "DUZELTME_YOK":
                    a.Add("Düzeltme yok/doğrulanamadı: sunucuyu internetten yalıtın, desteklenen Windows/.NET sürümüne taşıyın. Geçici katman: NemesIISGuard.exe fix --mitigate --block-iocs");
                    break;
                case "YAMALI_YENIDEN_BASLATMA_BEKLIYOR":
                    a.Add("SUNUCUYU YENİDEN BAŞLATIN: yama, yeniden başlatma olmadan etkin değildir.");
                    break;
                case "BILINMIYOR":
                    a.Add("Aracı yönetici olarak yeniden çalıştırın; yama durumu okunamadı.");
                    break;
            }
            if (r.IisInstalled)
                a.Add("Aralık 2026 Windows toplu güncellemesinin de kurulu olduğunu doğrulayın (CVE-2026-145705 'iis2bleed' ayrı bir güncellemeyle kapanır): NemesIISGuard.exe scan --check-updates");
            if (exposed)
            {
                a.Add("Yama + yeniden başlatmadan SONRA machineKey'leri döndürün (sunucu 8 Aralık'tan itibaren yamasız ve erişilebilir kaldıysa, hiçbir iz bulunmasa bile): NemesIISGuard.exe fix --rotate-keys"
                    + "  | Sabit anahtar kullanan uygulamalar için 'genkey' ile üretip çiftlikteki tüm sunuculara aynı anda uygulayın. Oturumlar düşer.");
                a.Add("Bu aracı gözetim için zamanlayın: NemesIISGuard.exe install-task --interval 30   (sonuçlar Application olay günlüğüne 'NemesIISGuard' kaynağıyla yazılır)");
            }
            if (!r.Elevated) a.Add("Tam kapsam için aracı yönetici olarak çalıştırın (loglar, C:\\Windows\\Temp, w3wp modülleri yönetici ister).");
            if (a.Count == 0) a.Add("Bu sunucu için acil eylem görünmüyor. .NET Framework güncellemelerini yine de güncel tutun.");
        }
    }
}
