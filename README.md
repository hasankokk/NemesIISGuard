# NemesIISGuard

A single-file, dependency-free Windows tool for **CVE-2026-142748 (NemesIIS)** — the unauthenticated remote code execution flaw in classic ASP.NET on IIS. It checks the patch state of a server, hunts for signs of attack, applies remediation steps, and keeps watch continuously.

> [!IMPORTANT]
> **Keep updating until the server has Microsoft's update for CVE-2026-105519.**
> The 8 December 2026 .NET Framework update closes NemesIIS (CVE-2026-142748), but it is not the last update you need. CVE-2026-105519 is a separate IIS vulnerability that is also being exploited, and Microsoft fixed it in an out-of-band update released on 10 December 2026. A third one, CVE-2026-145705 ("iis2bleed", HTTP.sys), is fixed by the December 2026 Windows cumulative update.
>
> A server is done only when Windows Update offers nothing more: install, reboot, check again, and repeat until the CVE-2026-105519 update is installed. Confirm the KB number for your Windows version in the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519).
>
> **This tool verifies only the NemesIIS fix.** A `YAMALI` (patched) result says nothing about CVE-2026-105519 or CVE-2026-145705. To list what is still pending, run `.\NemesIISGuard.exe scan --check-updates`; to install it, run `.\NemesIISGuard.exe fix --patch-all --reboot` and repeat after each reboot.

```powershell
.\NemesIISGuard.exe

```

* **Requirements:** Windows Server 2012 or later (.NET Framework 4.5+, already present on servers). No installation needed.
* **SHA-256 of this build:** `5cb8d5118dde16e1398cd1a20b32b4a3f1db570238a668e4df7094b2de5f94c6`
* **Patch and indicator data:** as of 10 December 2026, 22:30 UTC.
* **Console output language:** Turkish. The JSON report (`--json`) uses stable English field names.

> A Turkish usage guide is in [KULLANIM.md](KULLANIM.md), and the background report on the vulnerability (sources, timeline, affected versions) is in [RAPOR.md](RAPOR.md).

## Quick start

1. Copy `NemesIISGuard.exe` to the server.
2. Double-click it (it asks for administrator elevation) or run it from an elevated command line:

```powershell
.\NemesIISGuard.exe

```

3. Read the first two lines of the output:
* **YAMA DURUMU** (patch status): `patched` / `vulnerable` / `reboot pending` / `no fix available` / `not affected`
* **SALDIRI İZİ** (attack traces): `no indicators` / `needs review` / `suspicious` / `signs of compromise`


4. The **YAPILMASI GEREKENLER** (action items) list at the end gives the steps specific to that server.

The scan is read-only; it changes nothing on the server.

## What the scan checks

| Area | Checks |
| --- | --- |
| **Patch** | Version of every `System.Web.dll` copy on disk (Framework folders and the GAC), installed KBs, pending reboot, old version still loaded in running `w3wp` processes |
| **Configuration** | IIS sites and application pools, pool identity, applications using a static `machineKey`, legacy path handling, presence of Exchange / SharePoint / WSUS / RD Web |
| **Logs** | Exploit request patterns in IIS and HTTPERR logs, requests to known web shell names, known attacker addresses |
| **Files** | Command output files and known tools in temp folders, web shell names and new scripts in web roots, compilation residue in `Temporary ASP.NET Files`, known malicious file hashes |
| **Persistence** | Scheduled tasks, Run keys, startup folders, new services, Defender exclusions, `svc_iis*` accounts, Administrators group members |
| **Runtime** | Child processes of `w3wp.exe`, known malicious process names, active connections to known command-and-control addresses |

## Remediation

Remediation requires administrator rights, lists what it is about to do first, and waits for you to type `EVET` (yes) — use `--yes` to skip the prompt.

```powershell
.\NemesIISGuard.exe fix --patch-all --reboot

```

| Option | What it does | Reversible? |
| --- | --- | --- |
| `--patch` | Installs pending .NET Framework security updates via Windows Update | By uninstalling the update |
| `--patch-all` | Installs all pending security updates, including the ones for CVE-2026-145705 (iis2bleed) and CVE-2026-105519; run it again after each reboot until nothing is pending | By uninstalling the update |
| `--reboot` | Reboots after 60 seconds if required | Cancel with `shutdown /a` |
| `--mitigate` | Adds three deny strings to IIS Request Filtering (`aspnet_webadmin`, `winsxs`, `/...`); backs up the IIS configuration first | `--unmitigate` |
| `--block-iocs` | Blocks known attacker addresses in Windows Firewall | `--unblock-iocs` |
| `--quarantine` | Moves exact-match files to `%ProgramData%\NemesIISGuard\quarantine` and lists them with their hashes | By moving the file back |
| `--rotate-keys` | Deletes auto-generated ASP.NET keys and recycles the application pools | No (new keys are generated) |

**Recommended order:**

```powershell
# 1. Mitigate and block known IOCs
.\NemesIISGuard.exe fix --mitigate --block-iocs

# 2. Apply patches and reboot
.\NemesIISGuard.exe fix --patch-all --reboot

# 3. Rotate keys after the reboot
.\NemesIISGuard.exe fix --rotate-keys

```

> `--rotate-keys` refuses to run unless the server is in the patched state; a key rotated before patching can be stolen again the same way. Key rotation ends active sessions.

For applications that use a static `machineKey`, the tool does not change the key itself (it has to change on every server in the farm at the same time). To generate a new key:

```powershell
.\NemesIISGuard.exe genkey

```

## Continuous monitoring

Scheduled task (recommended):

```powershell
.\NemesIISGuard.exe install-task --interval 30

```

The tool copies itself to `Program Files\NemesIISGuard` and scans every 30 minutes as SYSTEM. Results go to:

* `%ProgramData%\NemesIISGuard\reports\<SERVER>_latest.json` and `.txt`
* The Windows **Application** event log, source `NemesIISGuard`: **1000** information, **1001** warning (vulnerable or suspicious), **1002** signs of compromise. You can hook your monitoring or RMM tool to these event IDs.

Use `remove-task` to remove it, or `watch --interval 15` to watch live in an open window.

## Multi-server use

Have every server write its report to a shared folder:

```powershell
.\NemesIISGuard.exe scan --quiet --out \\fileserver\nemesiis

```

Then get a single table from any machine:

```powershell
.\NemesIISGuard.exe summary \\fileserver\nemesiis

```

This prints a summary to the console and writes `ozet.html` and `ozet.csv` to the folder. The exit code reflects the worst state found (`0` clean, `1` attention, `2` bad).

For remote execution, use your RMM tool, a GPO startup script, or PowerShell remoting. The tool does not ask for elevation in a non-interactive session; starting it as SYSTEM or as an administrator is enough. Grant write access to the report share but restrict read access: reports contain server configuration and finding details.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Patched or not affected, no known indicators |
| `1` | Vulnerable (patch missing) |
| `2` | No fix available for this version, or could not be verified |
| `3` | State could not be determined (usually not run as administrator) |
| `4` | Patch installed but reboot pending |
| `10` | Signs of compromise (critical indicator) |
| `11` | Suspicious findings (high indicator) |

## Other options

| Option | Description |
| --- | --- |
| `--since YYYY-MM-DD` | Start of the trace hunt (default `2026-12-01`) |
| `--check-updates` | Lists relevant updates pending in Windows Update |
| `--logs`, `--webroot`, `--temp FOLDER` | Additional log folder, web root, or temp folder |
| `--apphost FILE` | Inspects an `applicationHost.config` taken from another server, offline |
| `--max-log-mb N` | Total size cap, in MB, for the logs scanned (default 8192) |
| `--json` | Prints the report to standard output as JSON |
| `--ascii` | Simplifies Turkish characters (for older consoles) |
| `--no-save`, `--no-logs`, `--no-elevate`, `--quiet` | Disables report saving, log hunting, the elevation prompt, console output |

**Commands:** `scan` (default), `fix`, `watch`, `install-task`, `remove-task`, `summary`, `genkey`, `version`, `help`.

## Limits and honest notes

* **What was tested:** the scan, the log hunt, the file and web shell checks, IIS configuration parsing, the fleet summary, key generation, and the Windows Update query were run on a development machine with harmless test data and produced correct results.
* **What was not tested:** the `fix` operations (installing updates, Request Filtering, key rotation, quarantine, firewall), scheduled task installation, and the checks that require administrator rights were not run on a real IIS server; the development machine has no IIS. **Try it on a test server before production.**
* `--mitigate` is not a verified workaround. It is an extra layer that rejects the fixed path fragments seen in the known exploit request; Microsoft did not recommend it, it may miss variants, and it does not replace the patch.
* A "no indicators found" result does not prove the server is clean. In-memory payloads and unknown file names are not caught. A critical finding calls for forensic investigation.
* Compressed logs (`.zip`, `.gz`) are not scanned; extract them and pass them with `--logs`.
* The binary is unsigned. If downloaded from the internet, SmartScreen may warn, and some security software may flag it because of the indicator strings inside it.
* Indicators go stale fast. To update them, edit `src/Ioc.cs` and rebuild.

## Building from source

No extra tooling is required; the compiler that ships with Windows is used:

```powershell
.\build.cmd

```

Source files live under `src/`: `Program.cs` (command line and output), `Scan.cs` (patch and configuration), `Hunt.cs` (trace hunting), `Fix.cs` (remediation and monitoring), `Ioc.cs` (indicators and KB list), `Models.cs` (report structure). Every build produces a different hash.

## Contributing

Issues and pull requests are welcome — especially results from real IIS servers, and indicator updates to `src/Ioc.cs` with a source and a timestamp.

## License

[MIT](https://www.google.com/search?q=LICENSE). Provided as is, with no warranty: you are responsible for what it does on your servers.
