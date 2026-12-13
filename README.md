# nemesiis-waf

A lightweight, zero-dependency **Native C++ IIS Global Module (`CGlobalModule`)** designed to protect Windows IIS servers (**IIS 7.0 – 10.0**, **Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022**) against **CVE-2026-142748 (NemesIIS)** — with optional Fail-Open forwarding to an external HTTP WAF sidecar.

- **Drop-in protection**: Installs once at the IIS server level and protects **all sites and AppPools (64-bit & 32-bit)** without changing ports, TLS bindings, DNS, or `web.config`.
- **Zero runtime dependencies**: Statically linked (`/MT`, `_WIN32_WINNT=0x0600`), importing only OS-built-in `WINHTTP.dll`, `WS2_32.dll`, and `KERNEL32.dll` (no VC++ Redistributable, no .NET, no PowerShell required).
- **Sub-millisecond, ReDoS-proof inspection**: Single-pass, zero-allocation `O(N)` C++17 byte scanner operating directly on raw `HTTP.sys` request URIs.
- **Safe by design**: Hot-reloads `nemesiis_waf.ini` every 5 seconds for zero-downtime bypass (`enabled=0`) and provides automated IIS config snapshot + 3-tier rollback.

---

## Architecture

### Request Processing Pipeline

```text
Client HTTP/HTTPS Request
         │
         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Windows Kernel: HTTP.sys                                                │
│  • Receives wire bytes and populates HTTP_REQUEST.pRawUrl (un-normalized)│
│  • On newer Windows, may already reject %uXXXX / %0a / non-UTF8 (400)   │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ IIS Worker Process (w3wp.exe) — GL_PRE_BEGIN_REQUEST                    │
│   Priority: PRIORITY_ALIAS_FIRST (runs BEFORE URL Rewrite / ASP.NET)    │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ nemesiis_waf_x64.dll / nemesiis_waf_x86.dll (CGlobalModule)       │  │
│  │                                                                   │  │
│  │  1. Hot-Reloaded Config Snapshot (5s TTL, enabled=0 -> instant)   │  │
│  │  2. Read HTTP_REQUEST::pRawUrl (raw wire URI, zero normalization) │  │
│  │                                                                   │  │
│  │  3. Layer A — Built-in 0ms NemesIIS Detector (nemesiis_detector.h)│  │
│  │     • Rule 0 (P5):  ASP.NET codegen breakout grammar   -> 403     │  │
│  │     • Rule 1 (P10): Unicode quotes & line separators   -> 403/Log │  │
│  │     • Rule 2 (P11): Dot-segment & backslash traversal  -> 403     │  │
│  │     • Rule 3 (P90): ASCII quote / invalid UTF-8 (GBK)  -> Log     │  │
│  │                                                                   │  │
│  │  4. Layer B — Optional External WAF Sidecar (disabled by default) │  │
│  │     • Skips static assets, WebSockets, chunked & binary uploads   │  │
│  │     • Reads bounded text bodies (<= 256 KiB) and replays exact    │  │
│  │       bytes via IHttpRequest::InsertEntityBody()                  │  │
│  │     • WinHTTP Keep-Alive + 30ms timeout + circuit breaker         │  │
│  │     • Timeout / error -> 100% Fail-Open (never stalls IIS)        │  │
│  └───────────────┬───────────────────────────────────┬───────────────┘  │
│                  │ BLOCK (403 JSON + JSONL log)      │ ALLOW            │
│                  ▼                                   ▼                  │
│     GL_NOTIFICATION_HANDLED             GL_NOTIFICATION_CONTINUE        │
│     (IIS W3SVC logs sc-status=403)      (Normal IIS / ASP.NET pipeline) │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Decisions

1. **Why `GL_PRE_BEGIN_REQUEST` + `PRIORITY_ALIAS_FIRST` + `pRawUrl`?**
   - Many IIS WAF filters and managed `IHttpModule` plugins inspect the canonicalized URL after IIS or `.NET System.Uri` has already rewritten dot segments, decoded `%uXXXX` sequences, or stripped characters.
   - `nemesiis-waf` hooks IIS at the earliest possible global pipeline stage (`GL_PRE_BEGIN_REQUEST` with `PRIORITY_ALIAS_FIRST`) and reads `IHttpRequest::GetRawHttpRequest()->pRawUrl` directly from `HTTP.sys`, seeing the exact bytes sent over TCP before URL Rewrite, Classic ASP, or ASP.NET compilation ever run.

2. **Why a Zero-Allocation `O(N)` C++ State Machine Instead of Regex?**
   - Running a regex engine inside `w3wp.exe` on every HTTP request risks catastrophic backtracking (ReDoS), heap contention across IIS worker threads, and unpredictable latency spikes.
   - `src/nemesiis_detector.h` is a header-only, single-pass `O(N)` scanner with **zero dynamic memory allocations** on the hot path, decoding raw bytes, `%XX`, and IIS-specific `%uXXXX` escapes inline while validating percent-decoded UTF-8 byte streams in place.

3. **4-Rule Defense-in-Depth for CVE-2026-142748 (NemesIIS)**

   | Priority | Rule ID | Detection Target (Raw URI) | `strict` | `observe_quotes` |
   |---|---|---|---|---|
   | **5** | `nemesiis-0-codegen-breakout` | Exact ASP.NET codegen breakout grammar: quote (`"` / `\x93` / `\x94` / `“` / `”` / `＂`) + `,` + digits + optional integer/VB suffix (`u`/`s`/`i`/`l`/`%`/`&`) + `)` + terminator (`\0`/`\r`/`\n`/`\x85`/NEL/LS/PS) across raw, `%XX`, and `%uXXXX` encodings | **403 Block** | **403 Block** |
   | **10** | `nemesiis-1-unicode-quotes` | Standalone Unicode quotes & line separators (`U+201C`, `U+201D`, `U+FF02`, `U+0085`, `U+2028`, `U+2029`) in path | **403 Block** | Log (`DETECT`) |
   | **11** | `nemesiis-2-dot-traversal` | Path dot-segments (`../`, `.../`) and full-URI backslash traversal (`\..`, `%5c..`, `%255c..`, `%u005c..`) | **403 Block** | **403 Block** |
   | **90** | `nemesiis-3-observe` | Standalone ASCII `"` or invalid percent-decoded UTF-8 (e.g., legacy GBK/overlong UTF-8) in path | Log (`DETECT`) | Log (`DETECT`) |

   - `observe_quotes` mode lets file-download sites with Chinese curly quotes (`“` `”`) in filenames continue working with **zero false positives**, while still hard-blocking (`403`) every codegen breakout and traversal exploit.

4. **Thin Probe + Optional Sidecar Pattern (Never Embed a Heavy WAF Inside `w3wp.exe`)**
   - Embedding a full ModSecurity/Coraza rule engine directly inside `w3wp.exe` ties IIS stability to rule-engine memory bugs and forces AppPool recycles on every rule update.
   - Instead, `nemesiis-waf` keeps only the deterministic 0ms NemesIIS scanner in-process and delegates optional deep inspection (Layer B) over WinHTTP Keep-Alive (`POST /internal/inspect`) with a strict 30ms timeout and automatic circuit breaker (5 consecutive failures -> 30s Fail-Open cooldown).
   - Streaming uploads (`Transfer-Encoding: chunked`), WebSockets (`Upgrade`), binary/multipart uploads, and bodies larger than `max_body_bytes` (default 256 KiB) are never buffered. Small text bodies that are inspected are replayed verbatim back to IIS via `IHttpRequest::InsertEntityBody()`.

5. **Legacy Windows Server 2008 / 2012 Compatibility Engineering**
   - **Undecorated x86 export (`src/nemesiis_waf.def`)**: Explicit `EXPORTS RegisterModule` prevents MSVC x86 `__stdcall` name decoration (`_RegisterModule@12`), which otherwise causes 32-bit IIS AppPools to fail module loading.
   - **Static CRT (`/MT`) & Subsystem `6.0`**: Zero dependency on Visual C++ Redistributable packages.
   - **Zero PowerShell required**: Both the installer (`scripts/install-iis-module.bat`), uninstaller (`scripts/uninstall-iis-module.bat`), and raw-TCP acceptance verifier (`nemesiis_waf_verify.exe`) work natively on minimal Windows Server 2008 SP2 installations with no PowerShell or `.NET` dependency.

---

## Quick Start (Prebuilt Binaries)

Prebuilt `x64` / `x86` DLLs and the raw-TCP verifier are available directly in the [`bin/`](bin/) directory and on the [GitHub Releases](../../releases) page (built automatically via GitHub Actions on official Windows MSVC).

> **Note for Windows Server 2008 SP2 (non-R2)**: GitHub Actions builds use VS 2022 (`v143`), which natively supports **Windows Server 2008 R2 through 2022**. If you target legacy **Server 2008 SP2 (non-R2)**, compile locally with Visual Studio 2017 (`v141`) using `build.bat` (which automatically prefers VS 2017 when installed).

### 1. Install (Administrator `cmd.exe`)

Installing once registers both `NemesIISWaf64` (`bitness64`) and `NemesIISWaf32` (`bitness32`) globally across **every IIS site** on the machine:

```cmd
REM Standalone 0ms NemesIIS protection (works with any port/HTTPS binding)
scripts\install-iis-module.bat

REM Install and immediately run raw-TCP acceptance tests against local port 80
scripts\install-iis-module.bat strict 127.0.0.1 80

REM Lenient mode for sites with Chinese curly quotes in static filenames
scripts\install-iis-module.bat observe_quotes 127.0.0.1 80

REM Enable optional external HTTP WAF sidecar
scripts\install-iis-module.bat strict 127.0.0.1 80 http://198.51.100.10:19490/internal/inspect YOUR_SECRET_TOKEN
```

The installer automatically:
- Acquires a mutex lock (safe against accidental double-clicks);
- Snapshots `applicationHost.config` via `appcmd add backup` (preserving the pre-install snapshot name in `C:\Program Files\nemesiis-waf\initial_backup.txt`);
- Locks down ACLs on `nemesiis_waf.ini` and the DLLs (`SYSTEM`, `Administrators`, `IIS_IUSRS:R/RX`);
- Preserves existing `nemesiis_waf.ini` when re-run with no arguments.

### 2. Verify Protection

Use the included zero-dependency raw-TCP verifier (do **not** use browsers or `Invoke-WebRequest`, as client-side URL normalization hides raw attack bytes before they reach IIS):

```cmd
bin\nemesiis_waf_verify.exe --host 127.0.0.1 --port 80 --domain your-site.example.com --mode strict
```

Or on PowerShell 2.0+ (Server 2008 R2 / 2012+):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-iis-module.ps1 -TargetHost 127.0.0.1 -Port 80 -HostHeader "your-site.example.com"
```

> **Host-header bound sites**: Always pass `--domain` / `-HostHeader` matching a configured IIS site binding. Requests sent to an unbound raw IP are rejected by `HTTP.sys` with `404` before entering `w3wp.exe`.

### 3. Audit Logs

Every blocked (`BLOCK`) or observed (`DETECT`) request is written immediately to both:

1. **Structured JSONL log** (`C:\ProgramData\nemesiis-waf\audit.jsonl`, auto-rotates at 20 MiB to `.1`):
   ```json
   {"@timestamp":"2026-12-11T09:15:02.123Z","module":"nemesiis_waf","action":"BLOCK","rule_id":"nemesiis-0-codegen-breakout","client_ip":"203.0.113.7","host":"site.example.com","method":"GET","raw_uri":"/a/%22,0)%c2%85/x.aspx","status":403,"reason":"CVE-2026-142748 NemesIIS: ASP.NET codegen quote/comma/paren/terminator breakout in raw URI path"}
   ```
2. **Native IIS W3SVC access logs** (`C:\inetpub\logs\LogFiles\W3SVC*`): records `sc-status=403` automatically because `GL_LOG_REQUEST` still executes after `GL_NOTIFICATION_HANDLED`.

---

## Rollback & Emergency Bypass

| Tier | Action | Impact |
|---|---|---|
| **Tier 1: 5-second emergency bypass** | Set `enabled=0` in `C:\Program Files\nemesiis-waf\nemesiis_waf.ini` | **Zero downtime**, takes effect within 5s without `iisreset` |
| **Tier 2: Clean uninstall** | `scripts\uninstall-iis-module.bat --recycle` | Unregisters both modules and triggers overlapped AppPool recycle |
| **Tier 3: Full purge or snapshot restore** | `scripts\uninstall-iis-module.bat --purge` or `--restore <name from initial_backup.txt>` | Removes all files or restores exact pre-install `applicationHost.config` |

---

## Build from Source

### Windows (Official MSVC — Required for IIS DLL ABI)

Requires Visual Studio / Build Tools for Visual Studio with the **Desktop development with C++** workload and Windows SDK (`httpserv.h`, `winhttp.lib`):

```cmd
build.bat
```

`build.bat` automatically runs all **79 C++ detector unit tests** and outputs:
- `bin\nemesiis_waf_x64.dll`
- `bin\nemesiis_waf_x86.dll`
- `bin\nemesiis_waf_verify.exe`

### Linux / macOS (Detector Unit Tests Only)

```bash
clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Isrc tests/test_nemesiis.cpp -o test_nemesiis && ./test_nemesiis
```

---

## Repository Layout

```text
├── src/
│   ├── nemesiis_detector.h       # Zero-allocation O(N) CVE-2026-142748 byte scanner
│   ├── nemesiis_waf.cpp          # Native IIS CGlobalModule + optional Fail-Open WinHTTP sidecar
│   ├── nemesiis_waf.def          # Undecorated RegisterModule export for x86/x64 ABI
│   └── nemesiis_waf_verify.cpp   # Zero-dependency Win32 raw-TCP acceptance verifier
├── tests/
│   └── test_nemesiis.cpp         # 79-case deterministic unit test suite
├── scripts/
│   ├── install-iis-module.bat    # Zero-PowerShell installer (Server 2008–2022)
│   ├── uninstall-iis-module.bat  # Zero-PowerShell 3-tier uninstaller / rollback
│   ├── install-iis-module.ps1    # PowerShell 2.0+ installer
│   ├── uninstall-iis-module.ps1  # PowerShell 2.0+ uninstaller
│   └── verify-iis-module.ps1     # PowerShell 2.0+ raw-TCP acceptance verifier
├── bin/                          # Prebuilt MSVC x64/x86 DLLs & raw-TCP verifier
├── build.bat                     # Official MSVC build script (prefers VS 2017 v141)
├── nemesiis_waf.ini.example      # Sample hot-reloadable configuration
└── .github/workflows/
    └── build-and-release.yml     # Automated Windows MSVC CI + GitHub Releases
```

## License

[MIT](LICENSE)
