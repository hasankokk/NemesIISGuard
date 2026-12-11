using System;
using System.Collections.Generic;

namespace NemesIISGuard
{
    // Gostergeler (IOC) acik kaynak raporlarindan derlenmistir (Huntress, Field Effect, Blackpoint, Arctic Wolf,
    // Recon InfoSec, Acronis, Unit 42). Hizli degisen veridir; DataAsOf tarihinden sonrasi icin kaynaklari yeniden kontrol edin.
    static class Ioc
    {
        public const string DataAsOf = "2026-12-10 22:30 UTC";

        // Yuk dagitim / komuta-kontrol sunuculari
        public static readonly string[] C2Ips = {
            "149.104.111.71", "179.43.175.22", "45.248.9.172", "45.86.68.64", "129.226.91.205",
            "38.102.85.181", "45.39.198.18", "180.71.194.241", "134.255.225.217", "132.243.175.158",
            "104.243.43.115", "149.56.17.168", "38.242.137.130", "59.96.60.100"
        };

        // Istismar istegi gonderdigi bildirilen kaynak adresler (donusumlu; tek basina kanit degildir)
        public static readonly string[] ScannerIps = {
            "23.166.88.6", "23.166.88.228", "38.114.120.119", "186.190.215.154",
            "23.95.230.28", "23.154.136.177", "23.157.88.31", "38.91.106.5", "38.99.82.151", "38.107.226.234",
            "38.114.123.5", "38.143.66.60", "64.227.158.5", "67.220.72.79", "67.220.73.34", "67.220.85.202",
            "134.209.196.5", "134.209.214.41", "137.184.195.44", "138.197.154.169", "159.65.90.60",
            "162.243.114.228", "169.197.142.15", "178.62.196.82", "178.128.46.165", "180.102.245.171",
            "203.55.81.2", "211.167.32.172", "211.167.38.218", "211.167.38.226", "211.167.49.15", "211.167.49.80",
            "216.36.117.81", "143.110.248.102", "159.223.33.120"
        };

        public static readonly HashSet<string> C2Set = new HashSet<string>(C2Ips, StringComparer.Ordinal);
        public static readonly HashSet<string> AllIpSet = BuildAll();

        static HashSet<string> BuildAll()
        {
            HashSet<string> h = new HashSet<string>(C2Ips, StringComparer.Ordinal);
            foreach (string s in ScannerIps) h.Add(s);
            return h;
        }

        // SHA-256 -> aciklama
        public static readonly Dictionary<string, string> Hashes = BuildHashes();

        static Dictionary<string, string> BuildHashes()
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            d.Add("f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41", "nw.exe / TDGate");
            d.Add("92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd", "PowerShell yukleyici betigi (Variant D)");
            d.Add("848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259", "cve.exe");
            d.Add("f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579", "avkiller dagitim arsivi");
            d.Add("64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb", "WINMM.dll (yan yukleme)");
            d.Add("9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8", "zoom.exe (yan yukleme tasiyicisi)");
            d.Add("a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01", "config_oegzvp.tmp (korunan yuk)");
            d.Add("958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e", "FleetAgent V8 (v8agent/winsvc)");
            // Asagidaki ucu ikincil ozetten alinmistir (dogrulanmamis)
            d.Add("1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96", "Administrator_svc.ps1 (dogrulanmamis)");
            d.Add("9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28", "godpotato-net4.exe (dogrulanmamis)");
            d.Add("99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820", "ASPX web shell (dogrulanmamis)");
            return d;
        }

        // 8 Aralik 2026 .NET Framework duzeltme paketleri (bilesen KB'leri + teklif KB'leri)
        public static readonly string[] FixKbs = {
            "KB5134786", "KB5137282", "KB5137284", "KB5137285", "KB5137286", "KB5137287", "KB5137288",
            "KB5137289", "KB5137290", "KB5137295", "KB5137297", "KB5137299", "KB5138063",
            "KB5139772", "KB5139773", "KB5139776", "KB5139806"
        };

        // IIS Istek Filtreleme icin gecici engel dizileri (yamanin yerini tutmaz)
        public static readonly string[] MitigationSequences = { "aspnet_webadmin", "winsxs", "/..." };

        public static string KbHint(int osBuild)
        {
            switch (osBuild)
            {
                case 14393: return "KB5137295 (.NET 4.8) ve/veya KB5134786 (.NET 3.5 / 4.6.2-4.7.2)";
                case 17763: return "KB5137289 (.NET 3.5 + 4.8) veya KB5137290 (.NET 3.5 + 4.6.2-4.7.2)";
                case 20348: return "KB5137287 (.NET 3.5 + 4.8) veya KB5137284 (.NET 3.5 + 4.8.1)";
                case 19044:
                case 19045: return "KB5137288 (.NET 3.5 + 4.8) veya KB5137285 (.NET 3.5 + 4.8.1)";
                case 22631: return "KB5137286 (kaynaklar celiskili; Microsoft Update Catalog'dan dogrulayin)";
                case 26100:
                case 26200: return "KB5137282 (.NET 3.5 + 4.8.1)";
                case 26300: return "KB5137299 (.NET 3.5 + 4.8.1)";
                case 28000: return "KB5137297 (.NET 4.8.1) ve KB5138063 (.NET 3.5)";
                case 9200:
                case 9600: return "YOK - Microsoft bu surum icin duzeltme yayimlamadi";
                default: return "MSRC guncelleme kilavuzundan (CVE-2026-142748) bu yapi icin KB'yi dogrulayin";
            }
        }
    }
}
