using System;
using System.Collections.Generic;

namespace NemesIISGuard
{
    public class Finding
    {
        public string Severity;   // KRITIK | YUKSEK | ORTA | BILGI
        public string Category;   // YAMA | YAPI | IOC-LOG | IOC-DOSYA | IOC-KALICILIK | IOC-SUREC | IOC-HESAP | IOC-AG
        public string Title;
        public string Detail;
        public string Path;
        public bool Quarantinable;
    }

    public class DllInfo { public string Path; public string Version; public string FixedIn; public string Status; }

    public class LoadedInfo { public int Pid; public string Path; public string Version; public string Status; }

    public class AppInfo
    {
        public string Site; public string App; public string Bindings; public string AppPool; public string Clr;
        public string Identity; public string PhysicalPath; public string TargetFramework;
        public string LegacyPathHandling; public string MachineKey;
    }

    public class LogSummary
    {
        public int Files; public int ArchivesSkipped; public long Bytes; public long Records;
        public int High; public int Medium; public int Low;
        public int HighIis200; public int HighIis500; public int HighIisOther; public int HighHttpErr;
        public int IocFileRequests; public int IocFileRequests200; public int KnownBadIpRecords;
        public string FirstHitUtc; public string LastHitUtc;
        public List<string> TopClients = new List<string>();
        public List<string> TopRules = new List<string>();
        public List<string> Samples = new List<string>();
    }

    public class Report
    {
        public string Tool = "NemesIISGuard";
        public string ToolVersion; public string IocDataAsOf;
        public string Host; public string ScanTimeUtc; public string Since;
        public string Os; public int OsBuild; public int OsUbr; public string OsInstallType; public bool IsDomainController;
        public string LastBootUtc; public bool Elevated; public bool Is64BitProcess;
        public bool IisInstalled; public string IisVersion; public bool AspNetEnabled;
        public string AspNetComponents = ""; public int AspNetHandlers;
        public List<string> RelatedProducts = new List<string>();
        public string PatchVerdict; public string CompromiseVerdict; public int ExitCode;
        public List<DllInfo> SystemWeb = new List<DllInfo>();
        public List<LoadedInfo> LoadedSystemWeb = new List<LoadedInfo>();
        public bool RebootPending; public string InstalledFixKbs = ""; public string LatestHotfix = "";
        public bool MitigationRequestFiltering;
        public List<AppInfo> Apps = new List<AppInfo>();
        public LogSummary Logs;
        public List<string> PendingUpdates = new List<string>();
        public List<Finding> Findings = new List<Finding>();
        public List<string> Actions = new List<string>();
        public List<string> Errors = new List<string>();
    }
}
