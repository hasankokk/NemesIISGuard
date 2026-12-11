using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace NemesIISGuard
{
    // Saldiri izi (IOC) arama: loglar, dosyalar, kalicilik, surecler, ag
    static partial class Program
    {
        const RegexOptions RO = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

        static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
        static readonly Encoding Cp1252 = Encoding.GetEncoding(1252);
        static readonly Encoding Cp1252Strict = Encoding.GetEncoding(1252, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        static readonly Encoding Utf8Strict = new UTF8Encoding(false, true);

        // ---- Log kurallari. Microsoft'un Azure WAF kurali (tirnak + virgul + sayi + ')' + satir sonu) ve Corelight
        //      imzalarinin tarif ettigi istek sekilleri icin bagimsiz yazilmis, kod cozulmus metin uzerinde calisan esdegerler.
        static readonly Regex RxBreakout = new Regex(
            "[\"\\u201c\\u201d\\uff02\\u0093\\u0094]\\s*[,\\uff0c]\\s*[0-9\\uff10-\\uff19]+(?:u?[sil]|[%&])?\\s*[)\\uff09]\\s*[\\x00\\r\\n\\u0085\\u2028\\u2029]", RO);
        static readonly Regex RxVbSub = new Regex(@"shared\s+sub\b[\s\S]*?\bend\s+sub", RO);
        static readonly Regex RxVbKw = new Regex(@"shared\s+sub\s+new|#end\s+externalsource|#externalsource", RO);
        static readonly Regex RxVbTokens = new Regex(@"#if\s+p\s*=|#const\s+p\s*=|sub\s+r\s*\(\s*__ctrl|httpcontext\.current\.response|wscript\.shell|nemesiis-(?:rce|end|cmd)|x-nemesiis", RO);
        static readonly Regex RxNonCanon = new Regex(@"[/\\](?:\.\.\x20+|\.{3,}\x20*)[/\\]", RO);
        static readonly Regex RxUQuote = new Regex("[\\u201c\\u201d\\uff02]", RO);
        static readonly Regex RxGenPunct = new Regex("[\\u2000-\\u206f]", RO);
        static readonly Regex RxWinSxs = new Regex(@"[/\\]winsxs(?:[/\\]|$)", RO);
        static readonly Regex RxBslash = new Regex(@"\?\\\.\.|^\\\.\.", RO);
        static readonly Regex RxAuthority = new Regex(@"^[a-z][a-z0-9+.\-]*://[^/?]*", RO);
        static readonly Regex RxIocReq = new Regex(
            @"/(?:o_[a-z0-9]{6}\.txt|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|ant\.aspx|resp1a2b3\.aspx|nms_k7p\.aspx|r399db\.txt|nemesiis-probe\.aspx|zz_probe\.txt)$", RO);

        // ---- Dosya / kalicilik kurallari
        static readonly Regex RxShellName = new Regex(@"^(w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|ant\.aspx|resp1a2b3\.aspx|nms_k7p\.aspx|nemesiis-probe\.aspx)$", RO);
        static readonly Regex RxProbeName = new Regex(@"^(r399db\.txt|zz_probe\.txt)$", RO);
        static readonly Regex RxShellContent = new Regex(
            @"eval\s*\(\s*Request|Request\s*(\.Item)?\s*\[[^\]]{1,40}\]\s*,\s*""unsafe""|WScript\.Shell|System\.Diagnostics\.Process|ProcessStartInfo|cmd\.exe|powershell|FromBase64String|Assembly\.Load|X-Cmd|Language\s*=\s*""?JScript|Request\.BinaryRead",
            RO);
        static readonly HashSet<string> ScriptExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".aspx", ".ashx", ".asmx", ".asax", ".ascx", ".cshtml", ".vbhtml", ".svc", ".soap", ".asp", ".asa", ".cer", ".php"
        };
        static readonly Regex RxSuspCmd = new Regex(
            @"\\windows\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\\programdata\\[^\\""\s]+\.(exe|bat|cmd|ps1|dll)\b|winsvc|netsvc|edgecomponentstaging"
            + @"|\s-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b"
            + @"|certutil(\.exe)?""?\s.*-(urlcache|decode)|\bmshta\b|filebin\.net|\.nip\.io|\.sslip\.io|frombase64string", RO);
        static readonly Regex RxTaskName = new Regex(@"^(WinComponent\w*|WinUpdate\w*|WinWatchdog\w*|MicrosoftEdgeUpdateTask[0-9a-f]{4})$", RO);
        static readonly Regex RxTaskExec = new Regex(@"<(Command|Arguments)>([^<]*)</\1>", RO);
        static readonly Regex RxRunName = new Regex(@"^(WinComponent\w*|WinUpdate\w*|WinWatchdog\w*)$", RO);
        static readonly Regex RxBadExclusion = new Regex(
            @"\\netsvc|\\windows\\temp|\\appdata\\local\\temp|edgecomponentstaging|^[a-z]:\\programdata\\?$|\\users\\public|\\inetpub|^[a-z]:\\?$|winsvc", RO);
        static readonly Regex RxShellProc = new Regex(
            @"^(cmd|powershell|pwsh|whoami|certutil|mshta|rundll32|bitsadmin|curl|reg|findstr|net|net1|schtasks|wscript|cscript|hostname|ipconfig|systeminfo|tasklist|netstat)\.exe$", RO);
        static readonly Regex RxBadProcName = new Regex(@"^(winsvc|netsvc|nm-helper|iis2|finalnimagent|v8agent|aghelper_x64|ths75esvc|xmrig)\.exe$", RO);
        static readonly Regex RxGroupMember = new Regex(@"Domain=""([^""]+)"",Name=""([^""]+)""", RO);
        // Saldiri komut sarmalayicilarinin biraktigi isaretciler (aracin kendi adi "NemesIISGuard" bilerek eslesmez)
        static readonly Regex RxCmdMarker = new Regex(
            @"NEMESIIS-(RCE|END|CMD)|__NEMESIIS_DONE__|echo\s+NEMESIIS[a-z0-9]{2,}0[0-9]\b|ENDNMSS|ARTEX-(P5|AVK)|echo\s+RCE:|echo\s+NMT\d+", RO);
        static readonly Regex RxFileMarker = new Regex(@"NEMESIIS(-RCE|-END|-CMD|[a-z0-9]{2,}0[0-9]\b)|__NEMESIIS_DONE__|ENDNMSS|ARTEX-(P5|AVK)|\bRCE:\d", RO);
        static readonly Regex RxRecon = new Regex(@"iis apppool\\|nt authority\\|Windows IP (Configuration|Yap)|Host Name\s*:|physicalPath\s*=", RO);

        class NameRule
        {
            public Regex Rx; public string Sev; public string What; public bool Quar; public bool RecentOnly;
            public NameRule(string rx, string sev, string what, bool quar, bool recentOnly)
            {
                Rx = new Regex(rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                Sev = sev; What = what; Quar = quar; RecentOnly = recentOnly;
            }
        }

        static readonly NameRule[] TempRules = {
            new NameRule(@"^o_[a-z0-9]{6}\.txt$", "YUKSEK", "NemesIIS komut çıktı dosyası (o_<6 karakter>.txt)", true, false),
            new NameRule(@"^nmx_[0-9a-f]{8}\.txt$", "YUKSEK", "Komut çıktı dosyası (nmx_<8 hex>.txt)", true, false),
            new NameRule(@"^(o|e|o\.txt|n1407d89c\.txt)$", "ORTA", "Komut çıktısı yakalama dosyası kalıbı (%TEMP%\\o, %TEMP%\\e)", false, true),
            new NameRule(@"^KB\d+\.tmp$", "ORTA", "Keşif çıktısı kalıbı (KB<rakam>.tmp)", false, true),
            new NameRule(@"\.b64$", "YUKSEK", "Base64 aşamalama dosyası (certutil -decode ile yük birleştirme)", true, true),
            new NameRule(@"^p\.ps1$", "YUKSEK", "İndirilmiş PowerShell betiği (p.ps1)", true, true),
            new NameRule(@"^(svc|gp|cve)\.exe$", "YUKSEK", "Bilinen araç adı (svc.exe / gp.exe = GodPotato / cve.exe)", true, false),
            new NameRule(@"^svchost\.exe$", "KRITIK", "System32 dışında svchost.exe (madenci aktarıcısı / yükleyici)", true, false),
            new NameRule(@"^(winsvc|netsvc|nw|nm-helper|iis2|FinalNimAgent|v8agent|AGHelper_x64|ths75esvc)\.exe$", "KRITIK", "Bilinen zararlı yazılım dosya adı", true, false),
            new NameRule(@"^godpotato.*\.exe$", "KRITIK", "GodPotato yetki yükseltme aracı", true, false),
            new NameRule(@"^config_oegzvp\.tmp$", "KRITIK", "Bilinen yük dosyası (config_oegzvp.tmp)", true, false),
            new NameRule(@"^avkiller.*\.zip$", "KRITIK", "Güvenlik yazılımı devre dışı bırakma paketi (avkiller)", true, false),
            new NameRule(@"^hdbnljaf", "YUKSEK", "Bilinen saldırı izi (hdbnljaf*)", true, false),
            new NameRule(@"^\.X83d322-u$", "YUKSEK", "Bilinen saldırı izi (.X83d322-u)", true, false),
            new NameRule(@"^zz_probe\.txt$", "ORTA", "Yazılabilirlik yoklama dosyası (zz_probe.txt)", true, false),
        };

        static NameRule MatchRule(string name)
        {
            foreach (NameRule nr in TempRules) if (nr.Rx.IsMatch(name)) return nr;
            return null;
        }

        static string Ts(DateTime utc) { return utc.ToString("yyyy-MM-dd HH:mm", Inv); }

        // =====================================================================================
        //  LOG AVI
        // =====================================================================================
        static bool IsHex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

        static void FlushBytes(List<byte> pending, StringBuilder sb)
        {
            if (pending.Count == 0) return;
            byte[] b = pending.ToArray();
            pending.Clear();
            try { sb.Append(Utf8Strict.GetString(b)); }
            catch (ArgumentException) { sb.Append(Cp1252.GetString(b)); }
        }

        static string PctDecodeOnce(string s)
        {
            if (s.IndexOf('%') < 0) return s;
            StringBuilder sb = new StringBuilder(s.Length);
            List<byte> pending = new List<byte>();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '%' && i + 5 < s.Length && (s[i + 1] == 'u' || s[i + 1] == 'U')
                    && IsHex(s[i + 2]) && IsHex(s[i + 3]) && IsHex(s[i + 4]) && IsHex(s[i + 5]))
                {
                    FlushBytes(pending, sb);
                    sb.Append((char)Convert.ToInt32(s.Substring(i + 2, 4), 16));
                    i += 5;
                    continue;
                }
                if (c == '%' && i + 2 < s.Length && IsHex(s[i + 1]) && IsHex(s[i + 2]))
                {
                    pending.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
                    i += 2;
                    continue;
                }
                FlushBytes(pending, sb);
                sb.Append(c);
            }
            FlushBytes(pending, sb);
            return sb.ToString();
        }

        static string PctDecode(string s, int passes)
        {
            for (int i = 0; i < passes; i++)
            {
                string n = PctDecodeOnce(s);
                if ((object)n == (object)s || n == s) break;
                s = n;
            }
            return s;
        }

        // Log satiri Latin-1 olarak okunur (her karakter = bir bayt); burada gercek metne cevrilir.
        static string DecodeBytes(string latin1)
        {
            bool ascii = true;
            for (int i = 0; i < latin1.Length; i++) if (latin1[i] >= 0x80) { ascii = false; break; }
            if (ascii) return latin1;
            byte[] b = Latin1.GetBytes(latin1);
            try { return Utf8Strict.GetString(b); }
            catch (ArgumentException) { return Cp1252.GetString(b); }
        }

        // IIS ham ASCII-disi istek baytlarini ANSI olarak yorumlayip UTF-8 yazabilir (or. U+201C -> "â€œ"); geri cevir.
        static string Unmojibake(string s)
        {
            bool cand = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == (char)0xe2 || c == (char)0xef || c == (char)0xc2) { cand = true; break; }
            }
            if (!cand) return null;
            try
            {
                string t = Utf8Strict.GetString(Cp1252Strict.GetBytes(s));
                return t == s ? null : t;
            }
            catch (ArgumentException) { return null; }
        }

        static bool Prefilter(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '%' || c == '"' || c == '\\' || c >= 0x80) return true;
                if (c == '.' && i + 1 < s.Length && s[i + 1] == '.') return true;
            }
            return s.IndexOf("shared", OIC) >= 0 || s.IndexOf("#end", OIC) >= 0 || s.IndexOf("winsxs", OIC) >= 0
                || s.IndexOf("aspnet_webadmin", OIC) >= 0 || s.IndexOf("nemesiis", OIC) >= 0 || s.IndexOf("wscript", OIC) >= 0;
        }

        // 0 = yok, 1 = dusuk, 2 = orta, 3 = yuksek
        static int Evaluate(string path, string q, HashSet<string> hits)
        {
            string zp = PctDecode(path, 3);
            string full = q.Length > 0 ? zp + "?" + q : zp;
            int sev = 0;

            bool nc = RxNonCanon.IsMatch(zp);
            bool uq = RxUQuote.IsMatch(zp);
            bool gp = RxGenPunct.IsMatch(zp);
            bool winsxs = RxWinSxs.IsMatch(zp) || RxWinSxs.IsMatch(q);
            bool vbkw = RxVbKw.IsMatch(full);
            bool cookieless = zp.IndexOf("/(", StringComparison.Ordinal) >= 0;
            bool bslash = RxBslash.IsMatch(full) || q.StartsWith("\\..", StringComparison.Ordinal);

            if (RxBreakout.IsMatch(full)) { hits.Add("tirnak-kirilmasi"); sev = 3; }
            if (RxVbSub.IsMatch(full)) { hits.Add("vb-shared-sub"); sev = 3; }
            if (full.IndexOf("aspnet_webadmin", OIC) >= 0) { hits.Add("webadmin-tasiyici"); sev = 3; }
            if (nc && uq && zp.IndexOf((char)0x2028) >= 0 && vbkw) { hits.Add("kod-enjeksiyon-yolu"); sev = 3; }
            if (winsxs && cookieless && gp && zp.IndexOf("/...", StringComparison.Ordinal) >= 0 && full.IndexOf("\\..", StringComparison.Ordinal) >= 0)
            { hits.Add("tam-zincir"); sev = 3; }

            if (nc && uq) { hits.Add("noktali-dizin&unicode-tirnak"); sev = Math.Max(sev, 2); }
            if (nc && gp) { hits.Add("noktali-dizin&unicode-noktalama"); sev = Math.Max(sev, 2); }
            if (zp.IndexOf((char)0xff02) >= 0 && zp.IndexOf("/..", StringComparison.Ordinal) >= 0) { hits.Add("tam-genislik-tirnak&noktanokta"); sev = Math.Max(sev, 2); }
            if (bslash && cookieless) { hits.Add("cookieless&ters-bolu"); sev = Math.Max(sev, 2); }
            if (winsxs && nc) { hits.Add("winsxs&noktali-dizin"); sev = Math.Max(sev, 2); }
            if (RxVbTokens.IsMatch(full)) { hits.Add("vb-isaretci"); sev = Math.Max(sev, 2); }

            if (sev == 0)
            {
                if (nc) { hits.Add("noktali-dizin"); sev = 1; }
                if (uq) { hits.Add("yolda-unicode-tirnak"); sev = 1; }
                if (winsxs) { hits.Add("winsxs-bolumu"); sev = 1; }
                if (vbkw) { hits.Add("vb-anahtar-sozcuk"); sev = 1; }
                if (bslash) { hits.Add("ters-bolu-noktanokta"); sev = 1; }
            }
            return sev;
        }

        static int Detect(string stem, string query, bool w3c, HashSet<string> hits, out string shown)
        {
            shown = null;
            bool hasQ = !(query == null || query == "-" || query.Length == 0);
            if (!Prefilter(hasQ ? stem + "?" + query : stem)) return 0;

            string ds = DecodeBytes(stem), dq = hasQ ? DecodeBytes(query) : "";
            string path, q;
            SplitViews(ds, dq, hasQ, w3c, out path, out q);
            int sev = Evaluate(path, q, hits);
            string p2 = Unmojibake(path), q2 = Unmojibake(q);
            if (p2 != null || q2 != null) sev = Math.Max(sev, Evaluate(p2 ?? path, q2 ?? q, hits));
            // ANSI log (gecerli UTF-8 degil): ham bayt gorunumunu de dene (0x93/0x94 tirnak, 0x85 satir sonu olarak yazilir)
            if (IsAnsi(stem) || (hasQ && IsAnsi(query)))
            {
                string rp, rq;
                SplitViews(stem, hasQ ? query : "", hasQ, w3c, out rp, out rq);
                sev = Math.Max(sev, Evaluate(rp, rq, hits));
            }
            if (sev > 0) shown = q.Length > 0 ? path + "?" + q : path;
            return sev;
        }

        static bool IsAnsi(string latin1)
        {
            bool ascii = true;
            for (int i = 0; i < latin1.Length; i++) if (latin1[i] >= 0x80) { ascii = false; break; }
            if (ascii) return false;
            try { Utf8Strict.GetString(Latin1.GetBytes(latin1)); return false; }
            catch (ArgumentException) { return true; }
        }

        static void SplitViews(string s, string qraw, bool hasQ, bool w3c, out string path, out string q)
        {
            if (w3c)
            {
                // IIS govdeyi bir kez cozer ve bosluklari '+' olarak yazar; sorgu ham kalir
                path = PctDecode(s.Replace('+', ' '), 1);
                q = hasQ ? PctDecode(qraw.Replace('+', ' '), 2) : "";
            }
            else
            {
                string u = s;
                Match am = RxAuthority.Match(u);
                if (am.Success) u = u.Substring(am.Length);
                int qi = u.IndexOf('?');
                path = PctDecode(qi >= 0 ? u.Substring(0, qi) : u, 2);
                q = qi >= 0 ? PctDecode(u.Substring(qi + 1).Replace('+', ' '), 2) : "";
            }
        }

        static void Bump(Dictionary<string, int> d, string k)
        {
            int v;
            d.TryGetValue(k, out v);
            d[k] = v + 1;
        }

        static void ScanLogFile(FileInfo f, string sinceStr, LogSummary s, Dictionary<string, int> clients,
            Dictionary<string, int> rules, List<string> hiSamples, List<string> otherSamples)
        {
            using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
            using (StreamReader sr = new StreamReader(fs, Latin1, false, 1 << 16))
            {
                s.Files++;
                s.Bytes += fs.Length;
                int iDate = -1, iTime = -1, iIp = -1, iStem = -1, iQuery = -1, iUri = -1, iStatus = -1, nFields = 0;
                bool haveFields = false;
                HashSet<string> hits = new HashSet<string>();
                string line;
                int ln = 0;
                while ((line = sr.ReadLine()) != null)
                {
                    ln++;
                    if (line.Length == 0) continue;
                    if (ln == 1 && line.Length >= 3 && line[0] == (char)0xef && line[1] == (char)0xbb && line[2] == (char)0xbf) line = line.Substring(3);
                    if (line.Length == 0) continue;
                    if (line[0] == '#')
                    {
                        if (line.StartsWith("#Fields:", OIC))
                        {
                            string[] fl = line.Substring(8).Trim().ToLowerInvariant().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                            nFields = fl.Length;
                            haveFields = true;
                            iDate = Array.IndexOf(fl, "date"); iTime = Array.IndexOf(fl, "time"); iIp = Array.IndexOf(fl, "c-ip");
                            iStem = Array.IndexOf(fl, "cs-uri-stem"); iQuery = Array.IndexOf(fl, "cs-uri-query");
                            iUri = Array.IndexOf(fl, "cs-uri"); iStatus = Array.IndexOf(fl, "sc-status");
                        }
                        continue;
                    }
                    s.Records++;
                    if (line.Length > 65536) line = line.Substring(0, 65536);

                    string date = null, time = null, ip = null, status = null, stem = null, query = null;
                    bool w3c = false, httperr = false;
                    if (haveFields)
                    {
                        string[] v = line.Split(' ');
                        if (v.Length == nFields)
                        {
                            if (iDate >= 0) date = v[iDate];
                            if (iTime >= 0) time = v[iTime];
                            if (iIp >= 0) ip = v[iIp];
                            if (iStatus >= 0) status = v[iStatus];
                            if (iStem >= 0) { stem = v[iStem]; query = iQuery >= 0 ? v[iQuery] : "-"; w3c = true; }
                            else if (iUri >= 0) { stem = v[iUri]; httperr = true; }
                        }
                    }
                    if (stem == null) stem = line;                 // bilinmeyen duzen: tum satiri tara
                    if (date != null && date.Length == 10 && string.CompareOrdinal(date, sinceStr) < 0) continue;
                    string ts = date != null ? date + " " + (time ?? "") : null;

                    bool badIp = ip != null && Ioc.AllIpSet.Contains(ip);
                    if (badIp) s.KnownBadIpRecords++;

                    if (w3c && RxIocReq.IsMatch(stem))
                    {
                        s.IocFileRequests++;
                        if (status == "200") s.IocFileRequests200++;
                        if (otherSamples.Count < 12)
                            otherSamples.Add("[IOC-DOSYA] " + ts + " " + ip + " durum=" + status + " " + Trunc(stem, 200) + "  (" + f.Name + ":" + ln + ")");
                    }

                    hits.Clear();
                    string shown;
                    int sev = Detect(stem, query, w3c, hits, out shown);
                    if (sev == 0) continue;

                    foreach (string h in hits) Bump(rules, h);
                    if (sev == 1) { s.Low++; continue; }
                    if (ip != null) Bump(clients, ip);
                    if (ts != null)
                    {
                        if (s.FirstHitUtc == null || string.CompareOrdinal(ts, s.FirstHitUtc) < 0) s.FirstHitUtc = ts;
                        if (s.LastHitUtc == null || string.CompareOrdinal(ts, s.LastHitUtc) > 0) s.LastHitUtc = ts;
                    }
                    string sample = ts + " " + ip + " durum=" + (status ?? "?") + (httperr ? " (HTTPERR)" : "") + " kurallar=" + string.Join(", ", hits.ToArray())
                        + " | " + Trunc(shown, 260) + "  (" + f.Name + ":" + ln + ")";
                    if (sev == 3)
                    {
                        s.High++;
                        if (httperr || !w3c) s.HighHttpErr++;
                        else if (status == "200") s.HighIis200++;
                        else if (status == "500") s.HighIis500++;
                        else s.HighIisOther++;
                        bool reached = w3c && (status == "200" || status == "500");
                        if (reached && hiSamples.Count < 12) hiSamples.Add("[YÜKSEK] " + sample);
                        else if (otherSamples.Count < 12) otherSamples.Add("[YÜKSEK] " + sample);
                    }
                    else
                    {
                        s.Medium++;
                        if (otherSamples.Count < 12) otherSamples.Add("[ORTA] " + sample);
                    }
                }
            }
        }

        static void HuntLogs(Report r, Options o)
        {
            LogSummary s = new LogSummary();
            r.Logs = s;
            List<string> dirs = new List<string>(LogDirs);
            dirs.Add(Expand(@"%SystemDrive%\inetpub\logs\LogFiles"));
            dirs.Add(Path.Combine(Sys32, @"LogFiles\HTTPERR"));
            dirs.AddRange(o.ExtraLogs);

            List<FileInfo> files = new List<FileInfo>();
            foreach (string d in dirs.Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(d)) continue;
                try { Directory.GetFileSystemEntries(d); }
                catch (Exception ex) { r.Errors.Add("Log klasörü okunamadı: " + d + " (" + ex.Message + ")"); continue; }
                Walk(d, 4, 300000, delegate(FileInfo f)
                {
                    string ext = f.Extension.ToLowerInvariant();
                    if (ext == ".gz" || ext == ".zip" || ext == ".bz2" || ext == ".7z")
                    {
                        if (f.LastWriteTimeUtc >= o.Since) s.ArchivesSkipped++;
                        return;
                    }
                    if (ext != ".log" && ext != ".txt") return;
                    if (f.LastWriteTimeUtc < o.Since) return;
                    files.Add(f);
                }, null);
            }

            Dictionary<string, int> clients = new Dictionary<string, int>(), rules = new Dictionary<string, int>();
            List<string> hi = new List<string>(), other = new List<string>();
            string sinceStr = o.Since.ToString("yyyy-MM-dd", Inv);
            long budget = o.MaxLogBytes;
            foreach (FileInfo f in files.GroupBy(x => x.FullName.ToLowerInvariant()).Select(g => g.First()).OrderByDescending(x => x.LastWriteTimeUtc))
            {
                if (budget <= 0) { r.Errors.Add("Log boyut sınırı doldu; eski loglar taranmadı (--max-log-mb ile artırın)."); break; }
                try { ScanLogFile(f, sinceStr, s, clients, rules, hi, other); budget -= f.Length; }
                catch (Exception ex) { r.Errors.Add("Log okunamadı: " + f.FullName + " (" + ex.Message + ")"); }
            }
            s.TopClients = clients.OrderByDescending(k => k.Value).Take(10)
                .Select(k => k.Key + " x" + k.Value + (Ioc.AllIpSet.Contains(k.Key) ? " [bilinen IOC]" : "")).ToList();
            s.TopRules = rules.OrderByDescending(k => k.Value).Take(12).Select(k => k.Key + " x" + k.Value).ToList();
            s.Samples.AddRange(hi);
            s.Samples.AddRange(other.Take(Math.Max(4, 16 - hi.Count)));

            string window = s.FirstHitUtc != null ? " İlk: " + s.FirstHitUtc + " UTC, son: " + s.LastHitUtc + " UTC." : "";
            if (s.HighIis200 > 0)
                AddF(r, "KRITIK", "IOC-LOG", "İstismar imzalı " + s.HighIis200 + " istek IIS'e ulaşmış ve HTTP 200 dönmüş",
                    "Sunucu o anda yamasızdıysa kod çalıştırılmış kabul edin." + window + " Örnekler log özetinde.", null, false);
            if (s.HighIis500 > 0)
                AddF(r, "YUKSEK", "IOC-LOG", "İstismar imzalı " + s.HighIis500 + " istek IIS'e ulaşmış ve HTTP 500 dönmüş",
                    "500 yanıtı başarısızlık demek değildir: enjekte edilen kod, hata fırlatılmadan önce çalışır." + window, null, false);
            if (s.HighIisOther > 0)
                AddF(r, "ORTA", "IOC-LOG", "İstismar imzalı " + s.HighIisOther + " istek IIS'e ulaşmış (200/500 dışı yanıt)",
                    "Çoğunlukla yanlış klasör sürümü deneyen yoklamalardır (404); durum kodu tek başına güvenilir değildir." + window, null, false);
            if (s.HighHttpErr > 0)
                AddF(r, "ORTA", "IOC-LOG", s.HighHttpErr + " istismar denemesi http.sys tarafından IIS'e ulaşmadan reddedilmiş (HTTPERR)",
                    "Sunucunun hedef alındığını gösterir; reddedilen istek kod çalıştırmaz." + window, null, false);
            if (s.Medium > 0)
                AddF(r, "ORTA", "IOC-LOG", s.Medium + " şüpheli yol kalıbı (istismar hazırlığı/yoklama)", "Ayrıntı log özetinde." + window, null, false);
            if (s.Low > 0)
                AddF(r, "BILGI", "IOC-LOG", s.Low + " zayıf gösterge (tek başına anlamlı değil)", null, null, false);
            if (s.IocFileRequests200 > 0)
                AddF(r, "KRITIK", "IOC-LOG", "Bilinen web shell / komut çıktısı dosya adına yapılan " + s.IocFileRequests200 + " istek HTTP 200 dönmüş",
                    "Dosya sunucuda var olmuş ve saldırgan tarafından okunmuş/çalıştırılmış demektir.", null, false);
            else if (s.IocFileRequests > 0)
                AddF(r, "ORTA", "IOC-LOG", "Bilinen web shell / çıktı dosyası adlarına " + s.IocFileRequests + " istek (200 dönen yok)", null, null, false);
            if (s.KnownBadIpRecords > 0)
                AddF(r, "BILGI", "IOC-LOG", "Bilinen saldırgan IP adreslerinden " + s.KnownBadIpRecords + " kayıt",
                    "Adresler dönüşümlüdür; tek başına kanıt değildir, istek kalıbıyla birlikte değerlendirin.", null, false);
        }

        // =====================================================================================
        //  DOSYA IZLERI
        // =====================================================================================
        static string ProfilesRoot()
        {
            try
            {
                using (RegistryKey b = Hklm64())
                using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (k != null)
                    {
                        string v = Convert.ToString(k.GetValue("ProfilesDirectory"), Inv);
                        if (!string.IsNullOrEmpty(v)) return Expand(v);
                    }
                }
            }
            catch { }
            return Expand(@"%SystemDrive%\Users");
        }

        static List<string> ProfileDirs()
        {
            List<string> l = new List<string>(SafeDirs(ProfilesRoot(), "*"));
            l.Add(Path.Combine(WinDir, @"System32\config\systemprofile"));
            l.Add(Path.Combine(WinDir, @"SysWOW64\config\systemprofile"));
            l.AddRange(SafeDirs(Path.Combine(WinDir, "ServiceProfiles"), "*"));
            return l;
        }

        static void InspectFlaggedFile(Report r, FileInfo f, string sev, string what, bool quar)
        {
            string detail = "Oluşturma " + Ts(f.CreationTimeUtc) + " UTC, değişiklik " + Ts(f.LastWriteTimeUtc) + " UTC, " + f.Length + " bayt";
            string text = f.Length <= 1024 * 1024 ? ReadSmallText(f.FullName, 1024 * 1024) : null;
            if (text != null)
            {
                if (RxFileMarker.IsMatch(text))
                {
                    sev = "KRITIK";
                    detail += "; içerikte NemesIIS komut işaretçisi var (komut bu sunucuda ÇALIŞTIRILMIŞ)";
                }
                else if (RxRecon.IsMatch(text) && SevRank(sev) < 3)
                {
                    sev = "YUKSEK";
                    detail += "; içerik keşif komutu çıktısına benziyor (whoami/ipconfig/hostname)";
                }
                if (text.IndexOf("AutoGenKey", OIC) >= 0 || text.IndexOf("validationKey", OIC) >= 0 || text.IndexOf("decryptionKey", OIC) >= 0)
                    AddF(r, "KRITIK", "IOC-DOSYA", "machineKey hırsızlığı kanıtı: komut çıktısında anahtar verisi var",
                        "Bu sunucunun ve aynı anahtarı paylaşan tüm sunucuların machineKey'leri çalınmış sayılmalı. Yama sonrası anahtarları döndürün; yama tek başına erişimi kesmez.", f.FullName, false);
            }
            string ext = f.Extension.ToLowerInvariant();
            if ((ext == ".exe" || ext == ".dll" || ext == ".zip" || ext == ".tmp" || ext == ".ps1" || ext == ".bat" || ext == ".aspx") && f.Length <= 200L * 1024 * 1024)
            {
                string h = Sha256(f.FullName);
                if (h != null)
                {
                    detail += "; SHA256=" + h;
                    string label;
                    if (Ioc.Hashes.TryGetValue(h, out label)) { sev = "KRITIK"; detail += " => BİLİNEN ZARARLI: " + label; }
                }
            }
            AddF(r, sev, "IOC-DOSYA", what, detail, f.FullName, quar);
        }

        static void CheckKnownHash(Report r, FileInfo f)
        {
            if (f.Length == 0 || f.Length > 200L * 1024 * 1024) return;
            string h = Sha256(f.FullName);
            string label;
            if (h != null && Ioc.Hashes.TryGetValue(h, out label))
                AddF(r, "KRITIK", "IOC-DOSYA", "Bilinen zararlı dosya (özet eşleşmesi): " + label, "SHA256=" + h, f.FullName, true);
        }

        static void HuntTempFiles(Report r, Options o)
        {
            List<string> temps = new List<string>();
            temps.Add(Path.Combine(WinDir, "Temp"));
            foreach (string p in ProfileDirs()) temps.Add(Path.Combine(p, @"AppData\Local\Temp"));
            temps.AddRange(o.ExtraTemps);

            foreach (string dir in temps.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(dir)) continue;
                FileInfo[] files;
                DirectoryInfo[] subs;
                try
                {
                    DirectoryInfo di = new DirectoryInfo(dir);
                    files = di.GetFiles();
                    subs = di.GetDirectories();
                }
                catch (Exception ex)
                {
                    if (dir.StartsWith(WinDir, OIC)) r.Errors.Add("Geçici klasör okunamadı: " + dir + " (" + ex.Message + ")");
                    continue;
                }
                foreach (FileInfo f in files)
                {
                    try
                    {
                        NameRule nr = MatchRule(f.Name);
                        if (nr == null)
                        {
                            string e = f.Extension.ToLowerInvariant();
                            if ((e == ".exe" || e == ".dll" || e == ".zip") && (f.CreationTimeUtc >= o.Since || f.LastWriteTimeUtc >= o.Since)) CheckKnownHash(r, f);
                            continue;
                        }
                        if (nr.RecentOnly && f.CreationTimeUtc < o.Since && f.LastWriteTimeUtc < o.Since) continue;
                        if (nr.Sev == "ORTA" && !nr.Quar)
                        {
                            // Genel adlar (o, e, o.txt, KB<rakam>.tmp) mesru araclarca da kullanilir: kullanici profillerinde
                            // yalnizca icerik saldiri isaretcisi ya da kesif ciktisi tasiyorsa bildir.
                            bool systemTemp = dir.StartsWith(WinDir, OIC) || o.ExtraTemps.Any(x => x.Equals(dir, OIC));
                            string t = f.Length <= 1024 * 1024 ? ReadSmallText(f.FullName, 1024 * 1024) : null;
                            bool evidence = t != null && (RxFileMarker.IsMatch(t) || RxRecon.IsMatch(t));
                            if (!systemTemp && !evidence) continue;
                        }
                        InspectFlaggedFile(r, f, nr.Sev, nr.What, nr.Quar);
                    }
                    catch { }
                }
                int n = 0;
                foreach (DirectoryInfo sd in subs)
                {
                    if (++n > 3000) break;
                    try
                    {
                        if (sd.Name.Equals("EdgeComponentStaging", OIC))
                            AddF(r, "KRITIK", "IOC-DOSYA", "Edge temalı Python arka kapı klasörü (EdgeComponentStaging)",
                                "Oluşturma " + Ts(sd.CreationTimeUtc) + " UTC. Gömülü Python ile çalışan arka kapı.", sd.FullName, false);
                        FileInfo[] inner = sd.GetFiles();
                        if (inner.Any(x => x.Name.Equals("zoom.exe", OIC)) && inner.Any(x => x.Name.Equals("WINMM.dll", OIC)))
                            AddF(r, "KRITIK", "IOC-DOSYA", "DLL yan yükleme paketi: zoom.exe + WINMM.dll aynı geçici klasörde",
                                "İmzalı zoom.exe üzerinden zararlı WINMM.dll yüklenir. Oluşturma " + Ts(sd.CreationTimeUtc) + " UTC.", sd.FullName, false);
                        foreach (FileInfo f in inner)
                        {
                            NameRule nr = MatchRule(f.Name);
                            if (nr != null && SevRank(nr.Sev) >= 4) InspectFlaggedFile(r, f, nr.Sev, nr.What, nr.Quar);
                        }
                    }
                    catch { }
                }
            }

            // ProgramData koku
            foreach (string n in new[] { "winsvc.exe", "pwsh.exe", "b.bat", "netsvc.exe" })
            {
                string p = Path.Combine(ProgramDataDir, n);
                if (File.Exists(p)) InspectFlaggedFile(r, new FileInfo(p), "KRITIK", "ProgramData kökünde bilinen zararlı dosya: " + n, true);
            }
            string netsvc = Path.Combine(ProgramDataDir, "netsvc");
            if (Directory.Exists(netsvc))
                AddF(r, "KRITIK", "IOC-DOSYA", "Kripto madenci klasörü: ProgramData\\netsvc", "XMRig tabanlı madenci ve yapılandırması (config.json).", netsvc, false);
            try
            {
                foreach (FileInfo f in new DirectoryInfo(ProgramDataDir).GetFiles())
                {
                    string e = f.Extension.ToLowerInvariant();
                    if (e != ".exe" && e != ".bat" && e != ".cmd" && e != ".ps1" && e != ".dll") continue;
                    if (f.CreationTimeUtc < o.Since && f.LastWriteTimeUtc < o.Since) continue;
                    if (r.Findings.Any(x => x.Path != null && x.Path.Equals(f.FullName, OIC))) continue;
                    InspectFlaggedFile(r, f, "ORTA", "ProgramData kökünde yeni çalıştırılabilir dosya", false);
                }
            }
            catch { }

            // Users\Public
            string pub = Environment.GetEnvironmentVariable("PUBLIC");
            if (string.IsNullOrEmpty(pub)) pub = Path.Combine(ProfilesRoot(), "Public");
            try
            {
                if (Directory.Exists(pub))
                {
                    foreach (FileInfo f in new DirectoryInfo(pub).GetFiles())
                    {
                        if (f.Name.Equals("AGHelper_x64.exe", OIC)) { InspectFlaggedFile(r, f, "KRITIK", "Bilinen zararlı dosya: AGHelper_x64.exe", true); continue; }
                        string e = f.Extension.ToLowerInvariant();
                        if ((e == ".exe" || e == ".dll" || e == ".ps1" || e == ".bat") && (f.CreationTimeUtc >= o.Since || f.LastWriteTimeUtc >= o.Since))
                            InspectFlaggedFile(r, f, "ORTA", "Users\\Public kökünde yeni çalıştırılabilir dosya", false);
                    }
                }
            }
            catch { }

            // Baslangic klasorleri ve sahte EdgeUpdate
            List<string> startups = new List<string>();
            try { startups.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)); } catch { }
            foreach (string p in ProfileDirs())
            {
                startups.Add(Path.Combine(p, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
                string eu = Path.Combine(p, @"AppData\Roaming\Microsoft\EdgeUpdate");
                if (Directory.Exists(eu))
                {
                    Walk(eu, 3, 5000, delegate(FileInfo f)
                    {
                        if (f.Extension.Equals(".exe", OIC))
                            InspectFlaggedFile(r, f, "YUKSEK", "Kullanıcı profili altında sahte EdgeUpdate çalıştırılabiliri (gerçeği Program Files'tadır)", true);
                    }, null);
                }
            }
            Regex rxStart = new Regex(@"^(WinComponent\.lnk|MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            foreach (string sdir in startups.Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    if (!Directory.Exists(sdir)) continue;
                    foreach (FileInfo f in new DirectoryInfo(sdir).GetFiles())
                        if (rxStart.IsMatch(f.Name)) InspectFlaggedFile(r, f, "KRITIK", "Başlangıç klasöründe bilinen kalıcılık dosyası: " + f.Name, true);
                }
                catch { }
            }
        }

        static void HuntWebRoots(Report r, Options o)
        {
            List<string> roots = new List<string>(WebRoots);
            roots.Add(Expand(@"%SystemDrive%\inetpub\wwwroot"));
            roots.AddRange(o.ExtraWebroots);
            List<string> distinct = roots.Where(x => !string.IsNullOrEmpty(x)).Select(x => x.TrimEnd('\\'))
                .Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists).ToList();
            distinct = distinct.Where(x => !distinct.Any(y => !y.Equals(x, OIC) && x.StartsWith(y + "\\", OIC))).ToList();

            List<string> recent = new List<string>();
            int recentCount = 0;
            foreach (string root in distinct)
            {
                Walk(root, 12, 400000, delegate(FileInfo f)
                {
                    if (RxShellName.IsMatch(f.Name)) { InspectFlaggedFile(r, f, "KRITIK", "Bilinen web shell dosya adı", true); return; }
                    if (RxProbeName.IsMatch(f.Name)) { InspectFlaggedFile(r, f, "ORTA", "Bilinen yoklama/çıktı dosyası adı", true); return; }
                    if (!ScriptExt.Contains(f.Extension)) return;
                    string dl = (f.DirectoryName ?? "").ToLowerInvariant();
                    bool oddDir = dl.Contains("\\aspnet_client") || dl.EndsWith("\\system_web", StringComparison.Ordinal) || dl.Contains("\\system_web\\");
                    bool isRecent = f.CreationTimeUtc >= o.Since || f.LastWriteTimeUtc >= o.Since;
                    if (!isRecent && !oddDir) return;
                    string text = f.Length <= 2 * 1024 * 1024 ? ReadSmallText(f.FullName, 2 * 1024 * 1024) : null;
                    Match m = text != null ? RxShellContent.Match(text) : Match.Empty;
                    string when = "Oluşturma " + Ts(f.CreationTimeUtc) + " UTC, değişiklik " + Ts(f.LastWriteTimeUtc) + " UTC";
                    if (oddDir)
                        AddF(r, m.Success ? "KRITIK" : "YUKSEK", "IOC-DOSYA", "aspnet_client / system_web altında betik dosyası (bilinen web shell yerleştirme noktası)",
                            when + (m.Success ? "; şüpheli içerik: " + Trunc(m.Value, 40) : ""), f.FullName, false);
                    else if (m.Success)
                        AddF(r, "YUKSEK", "IOC-DOSYA", "Yeni/değişmiş betikte komut çalıştırma kalıbı (web shell olabilir - elle doğrulayın)",
                            when + "; eşleşen: " + Trunc(m.Value, 40), f.FullName, false);
                    else
                    {
                        recentCount++;
                        if (recent.Count < 25) recent.Add(f.FullName + " (" + f.LastWriteTimeUtc.ToString("MM-dd HH:mm", Inv) + ")");
                    }
                }, null);
            }
            if (recentCount > 0)
                AddF(r, "ORTA", "IOC-DOSYA", r.Since + " tarihinden beri oluşturulan/değişen " + recentCount + " sunucu betiği var",
                    "Kendi dağıtımlarınızla karşılaştırın; tanımadıklarınız web shell olabilir. " + string.Join(" | ", recent.ToArray()), null, false);
        }

        static void HuntAspNetTemp(Report r, Options o)
        {
            int hits = 0;
            string net = Path.Combine(WinDir, "Microsoft.NET");
            foreach (string fw in SafeDirs(net, "Framework*"))
                foreach (string v in SafeDirs(fw, "v*"))
                {
                    string t = Path.Combine(v, "Temporary ASP.NET Files");
                    if (!Directory.Exists(t)) continue;
                    Walk(t, 6, 300000, delegate(FileInfo f)
                    {
                        if (f.LastWriteTimeUtc < o.Since && f.CreationTimeUtc < o.Since) return;
                        string ext = f.Extension.ToLowerInvariant();
                        if (ext != ".vb" && ext != ".cs" && ext != ".compiled" && ext != ".cmdline" && ext != ".out" && ext != ".err") return;
                        string text = ReadSmallText(f.FullName, 1024 * 1024);
                        if (text == null) return;
                        bool carrier = text.IndexOf("aspnet_webadmin", OIC) >= 0;
                        bool sxs = text.IndexOf("\\winsxs\\", OIC) >= 0 || text.IndexOf("/winsxs/", OIC) >= 0;
                        bool shell = text.IndexOf("WScript.Shell", OIC) >= 0;
                        if (!carrier && !sxs && !shell) return;
                        if (hits++ >= 20) return;
                        AddF(r, carrier || (sxs && shell) ? "KRITIK" : "YUKSEK", "IOC-DOSYA",
                            carrier ? "WinSxS taşıyıcı sayfasının derleme kalıntısı: istismar isteği ASP.NET derleyicisine ULAŞMIŞ"
                                    : "ASP.NET derleme kalıntısında şüpheli içerik (" + (sxs ? "WinSxS yolu" : "WScript.Shell") + ")",
                            "Değişiklik " + Ts(f.LastWriteTimeUtc) + " UTC. Bu sunucuda saldırgan kodu derlenmiş/çalışmış olabilir; dosyayı kanıt olarak saklayın.", f.FullName, false);
                    }, null);
                }
        }

        // =====================================================================================
        //  KALICILIK, HESAP, SUREC, AG
        // =====================================================================================
        static void HuntTasks(Report r, Options o)
        {
            string root = Path.Combine(Sys32, "Tasks");
            if (!Directory.Exists(root)) return;
            try { Directory.GetFiles(root); }
            catch (Exception ex) { r.Errors.Add("Zamanlanmış görevler okunamadı (yönetici gerekir): " + ex.Message); return; }
            Walk(root, 8, 50000, delegate(FileInfo f)
            {
                if (f.Name.Equals("NemesIISGuard", OIC)) return;
                bool nameHit = RxTaskName.IsMatch(f.Name);
                bool isRecent = f.CreationTimeUtc >= o.Since || f.LastWriteTimeUtc >= o.Since;
                if (!nameHit && !isRecent) return;
                string xml = ReadSmallText(f.FullName, 1024 * 1024) ?? "";
                string cmd = string.Join(" ", RxTaskExec.Matches(xml).Cast<Match>().Select(m => WebUtility.HtmlDecode(m.Groups[2].Value)).ToArray());
                bool cmdHit = RxSuspCmd.IsMatch(cmd);
                string rel = f.FullName.Substring(root.Length).TrimStart('\\');
                if (nameHit)
                    AddF(r, cmdHit ? "KRITIK" : "YUKSEK", "IOC-KALICILIK", "Bilinen kalıcılık görevi adı: " + rel,
                        "Oluşturma " + Ts(f.CreationTimeUtc) + " UTC; komut: " + Trunc(cmd, 300), f.FullName, false);
                else if (cmdHit)
                    AddF(r, "YUKSEK", "IOC-KALICILIK", "Yeni zamanlanmış görev şüpheli komut çalıştırıyor: " + rel,
                        "Oluşturma " + Ts(f.CreationTimeUtc) + " UTC; komut: " + Trunc(cmd, 300), f.FullName, false);
            }, null);
        }

        static void CheckRunKey(Report r, RegistryKey b, string sub, string label)
        {
            try
            {
                using (RegistryKey k = b.OpenSubKey(sub))
                {
                    if (k == null) return;
                    foreach (string name in k.GetValueNames())
                    {
                        string data = Convert.ToString(k.GetValue(name, "", RegistryValueOptions.DoNotExpandEnvironmentNames), Inv);
                        bool nameHit = RxRunName.IsMatch(name);
                        bool dataHit = RxSuspCmd.IsMatch(data);
                        if (nameHit || dataHit)
                            AddF(r, nameHit && dataHit ? "KRITIK" : "YUKSEK", "IOC-KALICILIK", "Şüpheli otomatik başlatma kaydı: " + name,
                                label + "\\" + sub + " = " + Trunc(data, 300), null, false);
                    }
                }
            }
            catch { }
        }

        static void HuntRunKeys(Report r)
        {
            string[] subs = { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" };
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    foreach (string s in subs) CheckRunKey(r, b, s, view == RegistryView.Registry32 ? "HKLM(32)" : "HKLM");
            }
            using (RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            {
                foreach (string sid in hku.GetSubKeyNames())
                {
                    if (sid.EndsWith("_Classes", OIC)) continue;
                    foreach (string s in subs) CheckRunKey(r, hku, sid + "\\" + s, "HKU");
                }
            }
        }

        static void HuntAccounts(Report r)
        {
            if (!r.IsDomainController)
            {
                try
                {
                    using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name FROM Win32_UserAccount WHERE LocalAccount=TRUE"))
                    {
                        s.Options.Timeout = TimeSpan.FromSeconds(60);
                        foreach (ManagementObject mo in s.Get())
                        {
                            string name = Convert.ToString(mo["Name"], Inv);
                            if (name.StartsWith("svc_iis", OIC))
                                AddF(r, "KRITIK", "IOC-HESAP", "Bilinen arka kapı hesabı kalıbı: " + name,
                                    "GodPotato ile SYSTEM yetkisi alındıktan sonra gizli yönetici hesabı olarak oluşturulduğu bildirildi. Siz oluşturmadıysanız sunucu ele geçirilmiştir.", null, false);
                        }
                    }
                }
                catch (Exception ex) { r.Errors.Add("Yerel hesaplar okunamadı: " + ex.Message); }
            }
            try
            {
                string grp = new SecurityIdentifier("S-1-5-32-544").Translate(typeof(NTAccount)).Value;
                string gname = grp.Substring(grp.IndexOf('\\') + 1);
                string q = "SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent=\"Win32_Group.Domain='" + Environment.MachineName + "',Name='" + gname + "'\"";
                List<string> members = new List<string>();
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(q))
                {
                    s.Options.Timeout = TimeSpan.FromSeconds(60);
                    foreach (ManagementObject mo in s.Get())
                    {
                        Match m = RxGroupMember.Match(Convert.ToString(mo["PartComponent"], Inv));
                        if (m.Success) members.Add(m.Groups[1].Value + "\\" + m.Groups[2].Value);
                    }
                }
                members.Sort(StringComparer.OrdinalIgnoreCase);
                if (members.Count > 0)
                    AddF(r, "BILGI", "YAPI", "Yönetici grubu üyeleri: " + string.Join(", ", members.ToArray()),
                        "8 Aralık 2026'dan sonra eklenmiş, tanımadığınız üye olmadığını doğrulayın (gözetim kipi bu listedeki değişikliği bildirir).", null, false);
            }
            catch { }
        }

        static void HuntDefender(Report r)
        {
            string[] subs = {
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes"
            };
            using (RegistryKey b = Hklm64())
            {
                foreach (string sub in subs)
                {
                    try
                    {
                        using (RegistryKey k = b.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            foreach (string name in k.GetValueNames())
                            {
                                bool bad = RxBadExclusion.IsMatch(name);
                                if (bad)
                                    AddF(r, "YUKSEK", "IOC-KALICILIK", "Şüpheli Defender dışlaması: " + name,
                                        "Saldırganlar yük indirmeden önce kendi klasörlerini Defender dışlamasına ekliyor. Siz eklemediyseniz kaldırın ve klasörü inceleyin.", null, false);
                                else
                                    AddF(r, "BILGI", "YAPI", "Tanımlı Defender dışlaması: " + name, "Sizin eklediğiniz bir dışlama olduğunu doğrulayın.", null, false);
                            }
                        }
                    }
                    catch (System.Security.SecurityException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        static void HuntProcesses(Report r)
        {
            Dictionary<int, string> names = new Dictionary<int, string>();
            List<object[]> procs = new List<object[]>();
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
            {
                foreach (ManagementObject mo in s.Get())
                {
                    int pid = Convert.ToInt32(mo["ProcessId"], Inv);
                    names[pid] = Convert.ToString(mo["Name"], Inv);
                    procs.Add(new object[] { pid, Convert.ToInt32(mo["ParentProcessId"], Inv), names[pid],
                        Convert.ToString(mo["ExecutablePath"], Inv), Convert.ToString(mo["CommandLine"], Inv) });
                }
            }
            int self = Process.GetCurrentProcess().Id;
            foreach (object[] p in procs)
            {
                int pid = (int)p[0], ppid = (int)p[1];
                if (pid == self) continue;
                string name = (string)p[2] ?? "", path = (string)p[3] ?? "", cmd = (string)p[4] ?? "";
                string lname = name.ToLowerInvariant(), lpath = path.ToLowerInvariant();
                string parent;
                names.TryGetValue(ppid, out parent);

                if (parent != null && parent.Equals("w3wp.exe", OIC))
                {
                    if (lname == "vbc.exe" || lname == "csc.exe" || lname == "cvtres.exe")
                        AddF(r, "ORTA", "IOC-SUREC", "w3wp.exe şu an derleyici çalıştırıyor: " + name + " (PID " + pid + ")",
                            "Dağıtım veya ilk sayfa yüklemesi sonrası normaldir; aksi hâlde istismar derlemesi olabilir. Komut: " + Trunc(cmd, 200), null, false);
                    else if (lname != "conhost.exe" && lname != "werfault.exe" && lname != "w3wp.exe")
                        AddF(r, RxShellProc.IsMatch(lname) ? "KRITIK" : "YUKSEK", "IOC-SUREC", "w3wp.exe alt süreç çalıştırıyor: " + name + " (PID " + pid + ")",
                            "IIS çalışan sürecinden kabuk/araç başlatılması kod çalıştırma göstergesidir (bazı uygulamalar meşru olarak yapar; doğrulayın). Komut: " + Trunc(cmd, 300), path, false);
                }
                if (lname == "svchost.exe" && lpath.Length > 0 && !lpath.Contains("\\windows\\system32\\") && !lpath.Contains("\\windows\\syswow64\\") && !lpath.Contains("\\windows\\winsxs\\"))
                    AddF(r, "KRITIK", "IOC-SUREC", "System32 dışından çalışan svchost.exe (PID " + pid + ")", "Komut: " + Trunc(cmd, 300), path, false);
                if (RxBadProcName.IsMatch(lname))
                    AddF(r, "KRITIK", "IOC-SUREC", "Bilinen zararlı süreç adı çalışıyor: " + name + " (PID " + pid + ")", "Komut: " + Trunc(cmd, 300), path, false);
                if (lpath.Contains("\\edgecomponentstaging\\"))
                    AddF(r, "KRITIK", "IOC-SUREC", "EdgeComponentStaging klasöründen çalışan süreç: " + name + " (PID " + pid + ")", "Komut: " + Trunc(cmd, 300), path, false);
                else if (lpath.Contains("\\windows\\temp\\") && lname.EndsWith(".exe", StringComparison.Ordinal))
                    AddF(r, "ORTA", "IOC-SUREC", "Windows\\Temp klasöründen çalışan süreç: " + name + " (PID " + pid + ")",
                        "Kurulum programları için normal olabilir; tanımıyorsanız inceleyin. Komut: " + Trunc(cmd, 300), path, false);
                if (RxCmdMarker.IsMatch(cmd) && cmd.IndexOf("NemesIISGuard", OIC) < 0)
                    AddF(r, "KRITIK", "IOC-SUREC", "Komut satırında NemesIIS saldırı işaretçisi olan süreç: " + name + " (PID " + pid + ")", "Komut: " + Trunc(cmd, 300), path, false);
            }
        }

        static void HuntConnections(Report r)
        {
            foreach (TcpConnectionInformation c in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
            {
                IPAddress a = c.RemoteEndPoint.Address;
                try { if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4(); } catch { }
                string ip = a.ToString();
                if (Ioc.C2Set.Contains(ip))
                    AddF(r, "KRITIK", "IOC-AG", "Bilinen komuta-kontrol adresine ETKİN bağlantı: " + ip + ":" + c.RemoteEndPoint.Port,
                        "Bağlantı durumu: " + c.State + ". Sunucuyu hemen yalıtın.", null, false);
            }
        }

        static void HuntServices(Report r, Options o)
        {
            string q = "*[System[(EventID=7045) and TimeCreated[@SystemTime>='" + o.Since.ToString("yyyy-MM-ddTHH:mm:ss.000Z", Inv) + "']]]";
            EventLogQuery elq = new EventLogQuery("System", PathType.LogName, q);
            int total = 0;
            using (EventLogReader rd = new EventLogReader(elq))
            {
                EventRecord ev;
                while ((ev = rd.ReadEvent()) != null)
                {
                    using (ev)
                    {
                        if (++total > 3000) break;
                        string svc = "", img = "";
                        try
                        {
                            svc = Convert.ToString(ev.Properties[0].Value, Inv);
                            img = Convert.ToString(ev.Properties[1].Value, Inv);
                        }
                        catch { }
                        if (RxSuspCmd.IsMatch(img) || RxRunName.IsMatch(svc))
                            AddF(r, "YUKSEK", "IOC-KALICILIK", "Şüpheli yeni hizmet kurulmuş: " + svc,
                                "Zaman " + (ev.TimeCreated.HasValue ? Ts(ev.TimeCreated.Value.ToUniversalTime()) : "?") + " UTC; yol: " + Trunc(img, 300), null, false);
                    }
                }
            }
        }
    }
}
