// nemesiis-waf — Native IIS Global Module (IIS 7.0 / 7.5 / 8.0 / 8.5 / 10.0)
// Compatible with Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022.
//
// Build with official Microsoft MSVC + Windows SDK (httpserv.h + winhttp.lib) using /MT
// (static CRT, zero VC++ Redistributable dependency) via `build.bat`.
//
// Architecture:
//   1. Hooks GL_PRE_BEGIN_REQUEST at PRIORITY_ALIAS_FIRST to inspect HTTP.sys raw pRawUrl
//      BEFORE IIS URL normalization, URL Rewrite, Classic ASP, or ASP.NET handler dispatch.
//   2. Layer A (Built-in 0ms Fast-Path): Deterministic CVE-2026-142748 (NemesIIS) blocker
//      with zero external dependencies (works even on air-gapped Windows Server 2008 boxes).
//   3. Layer B (Optional Sidecar Full WAF): Calls an external HTTP WAF sidecar
//      `POST /internal/inspect` over WinHTTP Keep-Alive with strict timeout (default 30ms)
//      and consecutive-failure circuit breaker (100% Fail-Open — never stalls or crashes IIS).

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 // Windows Vista / Windows Server 2008 minimum ABI
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <httpserv.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "nemesiis_detector.h"

#ifdef _MSC_VER
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

namespace {

constexpr DWORD kDefaultTimeoutMs = 30;
constexpr DWORD kMaxTimeoutMs = 500;
constexpr DWORD kDefaultMaxBodyBytes = 262144; // 256 KiB cap for sidecar text inspection
constexpr LONG  kDefaultCircuitFailures = 5;
constexpr DWORD kDefaultCircuitCooldownMs = 30000;
constexpr DWORD kConfigReloadIntervalMs = 5000;
constexpr DWORD kMaxAuditLogBytes = 20 * 1024 * 1024; // 20 MiB single-file rotation

struct ModuleConfig {
    bool enabled = true;
    nemesiis::NemesIISMode nemesiis_mode = nemesiis::NemesIISMode::Strict;
    std::wstring inspect_url;     // e.g. http://10.0.0.10:19490/internal/inspect (optional)
    std::string inspect_token;    // X-WAF-Inspect-Token
    DWORD timeout_ms = kDefaultTimeoutMs;
    DWORD max_body_bytes = kDefaultMaxBodyBytes;
    LONG cb_failures = kDefaultCircuitFailures;
    DWORD cb_cooldown_ms = kDefaultCircuitCooldownMs;
    std::wstring audit_log_path = L"C:\\ProgramData\\nemesiis-waf\\audit.jsonl";
    // Parsed URL components for WinHTTP
    bool has_sidecar = false;
    bool sidecar_https = false;
    std::wstring sidecar_host;
    INTERNET_PORT sidecar_port = 0;
    std::wstring sidecar_path;
};

HMODULE g_hModule = nullptr;
CRITICAL_SECTION g_cfgLock;
CRITICAL_SECTION g_logLock;
bool g_locksInit = false;

ModuleConfig g_cfg;
ULONGLONG g_lastCfgLoadTick = 0;
std::wstring g_iniPath;

HINTERNET g_hWinHttpSession = nullptr;
std::atomic<LONG> g_consecutiveFailures{0};
std::atomic<ULONGLONG> g_circuitOpenUntilTick{0};

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return L"";
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return L"";
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], needed);
    return out;
}

std::string json_escape(const char* s, size_t len) {
    std::string out;
    out.reserve(len + 16);
    for (size_t i = 0; i < len && out.size() < 1024; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\r': out += "\\r"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7F) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

void ensure_parent_dir(const std::wstring& filePath) {
    size_t slash = filePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return;
    std::wstring dir = filePath.substr(0, slash);
    CreateDirectoryW(dir.c_str(), nullptr);
}

void write_audit_event(
    const std::wstring& logPath,
    const char* action,
    const char* rule_id,
    const std::string& client_ip,
    const std::string& host,
    const std::string& method,
    const char* raw_uri,
    size_t raw_uri_len,
    int status,
    const char* reason
) {
    if (logPath.empty()) return;
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char ts[40];
    std::snprintf(ts, sizeof(ts), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    std::string line = "{\"@timestamp\":\"";
    line += ts;
    line += "\",\"module\":\"nemesiis_waf\",\"action\":\"";
    line += action ? action : "";
    line += "\",\"rule_id\":\"";
    line += rule_id ? rule_id : "";
    line += "\",\"client_ip\":\"";
    line += json_escape(client_ip.data(), client_ip.size());
    line += "\",\"host\":\"";
    line += json_escape(host.data(), host.size());
    line += "\",\"method\":\"";
    line += json_escape(method.data(), method.size());
    line += "\",\"raw_uri\":\"";
    line += json_escape(raw_uri ? raw_uri : "", raw_uri_len);
    line += "\",\"status\":";
    line += std::to_string(status);
    line += ",\"reason\":\"";
    line += json_escape(reason ? reason : "", reason ? std::strlen(reason) : 0);
    line += "\"}\n";

    EnterCriticalSection(&g_logLock);
    ensure_parent_dir(logPath);
    // Simple single-backup rotation when exceeding 20 MiB
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(logPath.c_str(), GetFileExInfoStandard, &fad)) {
        ULONGLONG sz = (static_cast<ULONGLONG>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        if (sz >= kMaxAuditLogBytes) {
            std::wstring bak = logPath + L".1";
            MoveFileExW(logPath.c_str(), bak.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
    }
    HANDLE hFile = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hFile, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        CloseHandle(hFile);
    }
    LeaveCriticalSection(&g_logLock);
}

std::wstring get_ini_string(const wchar_t* key, const wchar_t* defVal) {
    wchar_t buf[2048]{};
    GetPrivateProfileStringW(L"nemesiis_waf", key, defVal, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])), g_iniPath.c_str());
    return std::wstring(buf);
}

void parse_sidecar_url(ModuleConfig& cfg) {
    cfg.has_sidecar = false;
    if (cfg.inspect_url.empty()) return;

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[512]{};
    wchar_t pathBuf[1024]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = static_cast<DWORD>(sizeof(hostBuf) / sizeof(hostBuf[0]));
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = static_cast<DWORD>(sizeof(pathBuf) / sizeof(pathBuf[0]));

    if (!WinHttpCrackUrl(cfg.inspect_url.c_str(), static_cast<DWORD>(cfg.inspect_url.size()), 0, &uc)) {
        return;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return;
    }
    cfg.has_sidecar = true;
    cfg.sidecar_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    cfg.sidecar_host.assign(hostBuf, uc.dwHostNameLength);
    cfg.sidecar_port = uc.nPort;
    cfg.sidecar_path.assign(pathBuf, uc.dwUrlPathLength);
    if (cfg.sidecar_path.empty()) {
        cfg.sidecar_path = L"/internal/inspect";
    }
}

ModuleConfig get_config_snapshot() {
    ULONGLONG now = GetTickCount64();
    EnterCriticalSection(&g_cfgLock);
    if (g_lastCfgLoadTick == 0 || (now - g_lastCfgLoadTick) >= kConfigReloadIntervalMs) {
        ModuleConfig next;
        next.enabled = (GetPrivateProfileIntW(L"nemesiis_waf", L"enabled", 1, g_iniPath.c_str()) != 0);

        std::wstring nMode = get_ini_string(L"nemesiis_mode", L"strict");
        if (_wcsicmp(nMode.c_str(), L"off") == 0) {
            next.nemesiis_mode = nemesiis::NemesIISMode::Off;
        } else if (_wcsicmp(nMode.c_str(), L"observe_quotes") == 0) {
            next.nemesiis_mode = nemesiis::NemesIISMode::ObserveQuotes;
        } else {
            next.nemesiis_mode = nemesiis::NemesIISMode::Strict;
        }

        next.inspect_url = get_ini_string(L"inspect_url", L"");
        next.inspect_token = wide_to_utf8(get_ini_string(L"inspect_token", L""));

        int tMs = GetPrivateProfileIntW(L"nemesiis_waf", L"timeout_ms", static_cast<INT>(kDefaultTimeoutMs), g_iniPath.c_str());
        if (tMs <= 0) tMs = static_cast<int>(kDefaultTimeoutMs);
        if (tMs > static_cast<int>(kMaxTimeoutMs)) tMs = static_cast<int>(kMaxTimeoutMs);
        next.timeout_ms = static_cast<DWORD>(tMs);

        int maxBody = GetPrivateProfileIntW(L"nemesiis_waf", L"max_body_bytes", static_cast<INT>(kDefaultMaxBodyBytes), g_iniPath.c_str());
        if (maxBody < 0) maxBody = 0;
        if (maxBody > 1024 * 1024) maxBody = 1024 * 1024;
        next.max_body_bytes = static_cast<DWORD>(maxBody);

        int cbF = GetPrivateProfileIntW(L"nemesiis_waf", L"circuit_breaker_failures", static_cast<INT>(kDefaultCircuitFailures), g_iniPath.c_str());
        next.cb_failures = (cbF > 0) ? cbF : kDefaultCircuitFailures;

        int cbCd = GetPrivateProfileIntW(L"nemesiis_waf", L"circuit_breaker_cooldown_sec", 30, g_iniPath.c_str());
        next.cb_cooldown_ms = (cbCd > 0) ? static_cast<DWORD>(cbCd) * 1000u : kDefaultCircuitCooldownMs;

        next.audit_log_path = get_ini_string(L"audit_log_path", L"C:\\ProgramData\\nemesiis-waf\\audit.jsonl");
        parse_sidecar_url(next);

        g_cfg = next;
        g_lastCfgLoadTick = now;
    }
    ModuleConfig copy = g_cfg;
    LeaveCriticalSection(&g_cfgLock);
    return copy;
}

std::string extract_client_ip(const HTTP_REQUEST* rawReq) {
    if (!rawReq || !rawReq->Address.pRemoteAddress) return "";
    const sockaddr* sa = rawReq->Address.pRemoteAddress;
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return "";
}

std::string get_known_header(const HTTP_REQUEST* rawReq, HTTP_HEADER_ID id) {
    if (!rawReq) return "";
    const HTTP_KNOWN_HEADER& h = rawReq->Headers.KnownHeaders[id];
    if (!h.pRawValue || h.RawValueLength == 0) return "";
    return std::string(h.pRawValue, h.RawValueLength);
}

std::string extract_method(const HTTP_REQUEST* rawReq) {
    if (!rawReq) return "GET";
    switch (rawReq->Verb) {
        case HttpVerbGET:     return "GET";
        case HttpVerbHEAD:    return "HEAD";
        case HttpVerbPOST:    return "POST";
        case HttpVerbPUT:     return "PUT";
        case HttpVerbDELETE:  return "DELETE";
        case HttpVerbOPTIONS: return "OPTIONS";
        case HttpVerbTRACE:   return "TRACE";
        case HttpVerbCONNECT: return "CONNECT";
        case HttpVerbUnknown:
            if (rawReq->pUnknownVerb && rawReq->UnknownVerbLength > 0) {
                return std::string(rawReq->pUnknownVerb, rawReq->UnknownVerbLength);
            }
            return "GET";
        default:
            return "GET";
    }
}

bool should_read_body_for_sidecar(const std::string& contentType, const std::string& contentLength,
                                  const std::string& transferEncoding, const std::string& upgrade,
                                  DWORD maxBodyBytes, DWORD& outContentLen) {
    outContentLen = 0;
    if (maxBodyBytes == 0) return false;
    if (!upgrade.empty()) return false; // Never buffer WebSocket upgrades
    if (!transferEncoding.empty()) return false; // Never buffer chunked streaming uploads
    if (contentLength.empty()) return false;
    char* endPtr = nullptr;
    unsigned long long parsed = std::strtoull(contentLength.c_str(), &endPtr, 10);
    if (endPtr == contentLength.c_str() || parsed == 0 || parsed > maxBodyBytes) {
        return false; // Skip empty or >256KiB large uploads
    }
    // Only read text/API content types; skip binary/multipart/media uploads
    std::string ct = contentType;
    for (char& ch : ct) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
    }
    if (ct.find("application/json") == 0 ||
        ct.find("application/x-www-form-urlencoded") == 0 ||
        ct.find("application/xml") == 0 ||
        ct.find("text/") == 0 ||
        ct.find("application/soap+xml") == 0) {
        outContentLen = static_cast<DWORD>(parsed);
        return true;
    }
    return false;
}

bool is_static_asset(const char* rawUri, size_t len) {
    size_t pathLen = len;
    for (size_t i = 0; i < len; ++i) {
        if (rawUri[i] == '?') {
            return false; // Has query string -> inspect
        }
    }
    auto ends_with_ci = [&](const char* ext) {
        size_t elen = std::strlen(ext);
        if (pathLen < elen) return false;
        return nemesiis::detail::match_ci(rawUri, pathLen, pathLen - elen, ext, elen);
    };
    return ends_with_ci(".css") || ends_with_ci(".js") || ends_with_ci(".png") ||
           ends_with_ci(".jpg") || ends_with_ci(".jpeg") || ends_with_ci(".gif") ||
           ends_with_ci(".ico") || ends_with_ci(".svg") || ends_with_ci(".woff") ||
           ends_with_ci(".woff2") || ends_with_ci(".ttf") || ends_with_ci(".map");
}

struct SidecarDecision {
    bool block = false;
    int status = 403;
    std::string rule_ids;
};

void record_sidecar_failure(const ModuleConfig& cfg) {
    LONG f = g_consecutiveFailures.fetch_add(1) + 1;
    if (f >= cfg.cb_failures) {
        g_circuitOpenUntilTick.store(GetTickCount64() + cfg.cb_cooldown_ms);
    }
}

std::string strip_crlf(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c != '\r' && c != '\n') out.push_back(c);
    }
    return out;
}

SidecarDecision call_sidecar_inspect(
    const ModuleConfig& cfg,
    const std::string& host,
    const std::string& method,
    const char* rawUri,
    size_t rawUriLen,
    const std::string& clientIP,
    const std::string& userAgent,
    const std::string& contentType,
    const std::string& contentLength,
    const std::vector<char>& body
) {
    SidecarDecision dec;
    if (!cfg.has_sidecar || !g_hWinHttpSession) return dec;

    ULONGLONG now = GetTickCount64();
    if (now < g_circuitOpenUntilTick.load()) {
        return dec; // Circuit open -> 0ms Fail-Open
    }

    HINTERNET hConn = WinHttpConnect(g_hWinHttpSession, cfg.sidecar_host.c_str(), cfg.sidecar_port, 0);
    if (!hConn) {
        record_sidecar_failure(cfg);
        return dec;
    }

    DWORD flags = cfg.sidecar_https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"POST", cfg.sidecar_path.c_str(),
                                        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) {
        WinHttpCloseHandle(hConn);
        record_sidecar_failure(cfg);
        return dec;
    }

    // Strict latency budget — never stall IIS worker threads
    WinHttpSetTimeouts(hReq, static_cast<int>(cfg.timeout_ms), static_cast<int>(cfg.timeout_ms),
                       static_cast<int>(cfg.timeout_ms), static_cast<int>(cfg.timeout_ms));
    DWORD disableRedirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &disableRedirects, sizeof(disableRedirects));

    // Standard reverse-inspection sidecar headers
    std::wstring hdrs;
    hdrs += L"X-WAF-Orig-Host: " + utf8_to_wide(strip_crlf(host)) + L"\r\n";
    hdrs += L"X-WAF-Orig-Method: " + utf8_to_wide(strip_crlf(method)) + L"\r\n";
    hdrs += L"X-WAF-Orig-URI: " + utf8_to_wide(strip_crlf(std::string(rawUri, rawUriLen))) + L"\r\n";
    hdrs += L"X-WAF-Orig-Client-IP: " + utf8_to_wide(strip_crlf(clientIP)) + L"\r\n";
    if (!contentType.empty()) {
        hdrs += L"X-WAF-Orig-Content-Type: " + utf8_to_wide(strip_crlf(contentType)) + L"\r\n";
        hdrs += L"Content-Type: " + utf8_to_wide(strip_crlf(contentType)) + L"\r\n";
    }
    if (!contentLength.empty()) {
        hdrs += L"X-WAF-Orig-Body-Len: " + utf8_to_wide(strip_crlf(contentLength)) + L"\r\n";
    }
    if (!userAgent.empty()) {
        std::string origHdrJson = "{\"User-Agent\":\"" + json_escape(userAgent.data(), userAgent.size()) + "\"}";
        hdrs += L"X-WAF-Orig-Headers: " + utf8_to_wide(origHdrJson) + L"\r\n";
    }
    if (!cfg.inspect_token.empty()) {
        hdrs += L"X-WAF-Inspect-Token: " + utf8_to_wide(strip_crlf(cfg.inspect_token)) + L"\r\n";
    }

    LPVOID bodyPtr = body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data());
    DWORD bodyLen = static_cast<DWORD>(body.size());

    BOOL ok = WinHttpSendRequest(hReq, hdrs.c_str(), static_cast<DWORD>(hdrs.size()),
                                 bodyPtr, bodyLen, bodyLen, 0);
    if (ok) {
        ok = WinHttpReceiveResponse(hReq, nullptr);
    }
    if (!ok) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        record_sidecar_failure(cfg);
        return dec; // Fail-Open
    }

    DWORD statusCode = 0;
    DWORD statusSz = sizeof(statusCode);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSz, WINHTTP_NO_HEADER_INDEX);

    std::string respBody;
    if (statusCode == 200) {
        char buf[4096];
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0 && respBody.size() < 32768) {
            DWORD toRead = (avail < sizeof(buf)) ? avail : static_cast<DWORD>(sizeof(buf));
            DWORD read = 0;
            if (!WinHttpReadData(hReq, buf, toRead, &read) || read == 0) break;
            respBody.append(buf, read);
        }
        g_consecutiveFailures.store(0);
        g_circuitOpenUntilTick.store(0);

        // Parse minimal fields from external WAF sidecar /internal/inspect JSON:
        // {"allow":false,"status":403,"action":"BLOCK",...}
        if (respBody.find("\"action\":\"BLOCK\"") != std::string::npos ||
            respBody.find("\"allow\":false") != std::string::npos) {
            dec.block = true;
            if (respBody.find("\"status\":429") != std::string::npos) {
                dec.status = 429;
            } else {
                dec.status = 403;
            }
            dec.rule_ids = "sidecar";
        }
    } else {
        record_sidecar_failure(cfg);
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    return dec;
}

void write_block_response(IHttpContext* pHttpContext, int statusCode, const char* ruleId) {
    IHttpResponse* pResp = pHttpContext->GetResponse();
    if (!pResp) return;
    pResp->Clear();
    const char* statusText = (statusCode == 429) ? "Too Many Requests" : "Forbidden";
    pResp->SetStatus(static_cast<USHORT>(statusCode), statusText);
    const char kJsonCT[] = "application/json; charset=utf-8";
    pResp->SetHeader(HttpHeaderContentType, kJsonCT, static_cast<USHORT>(sizeof(kJsonCT) - 1), TRUE);

    std::string body = "{\"error\":\"blocked_by_waf\",\"module\":\"nemesiis_waf\",\"rule\":\"";
    body += (ruleId ? ruleId : "waf");
    body += "\"}";

    // Allocate response buffer from IIS request pool so lifetime outlives this callback safely.
    void* mem = pHttpContext->AllocateRequestMemory(static_cast<DWORD>(body.size()));
    if (mem) {
        std::memcpy(mem, body.data(), body.size());
        HTTP_DATA_CHUNK chunk{};
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.FromMemory.pBuffer = mem;
        chunk.FromMemory.BufferLength = static_cast<ULONG>(body.size());
        DWORD sent = 0;
        pResp->WriteEntityChunks(&chunk, 1, FALSE, FALSE, &sent);
    }
}

class NemesIISWafModule : public CGlobalModule {
public:
    GLOBAL_NOTIFICATION_STATUS OnGlobalPreBeginRequest(IN IPreBeginRequestProvider* pProvider) override {
        if (!pProvider) return GL_NOTIFICATION_CONTINUE;
        IHttpContext* pHttpContext = pProvider->GetHttpContext();
        if (!pHttpContext) return GL_NOTIFICATION_CONTINUE;
        IHttpRequest* pRequest = pHttpContext->GetRequest();
        if (!pRequest) return GL_NOTIFICATION_CONTINUE;

        ModuleConfig cfg = get_config_snapshot();
        if (!cfg.enabled) {
            return GL_NOTIFICATION_CONTINUE;
        }

        const HTTP_REQUEST* rawReq = pRequest->GetRawHttpRequest();
        if (!rawReq || !rawReq->pRawUrl || rawReq->RawUrlLength == 0) {
            return GL_NOTIFICATION_CONTINUE;
        }

        const char* rawUri = rawReq->pRawUrl;
        size_t rawUriLen = rawReq->RawUrlLength;
        std::string clientIP = extract_client_ip(rawReq);
        std::string host = get_known_header(rawReq, HttpHeaderHost);
        std::string method = extract_method(rawReq);

        // Layer A: 0ms built-in deterministic CVE-2026-142748 (NemesIIS) guard on HTTP.sys raw pRawUrl
        nemesiis::NemesIISResult nRes = nemesiis::inspect_nemesiis_raw_uri(rawUri, rawUriLen, cfg.nemesiis_mode);
        if (nRes.action == nemesiis::NemesIISAction::Block) {
            write_audit_event(cfg.audit_log_path, "BLOCK", nRes.rule_id, clientIP, host, method,
                              rawUri, rawUriLen, 403, nRes.reason);
            write_block_response(pHttpContext, 403, nRes.rule_id);
            return GL_NOTIFICATION_HANDLED;
        }
        if (nRes.action == nemesiis::NemesIISAction::Observe) {
            write_audit_event(cfg.audit_log_path, "DETECT", nRes.rule_id, clientIP, host, method,
                              rawUri, rawUriLen, 200, nRes.reason);
        }

        // Layer B: Optional external HTTP WAF sidecar inspection (Fail-Open)
        if (!cfg.has_sidecar) {
            return GL_NOTIFICATION_CONTINUE;
        }
        if (method == "GET" && is_static_asset(rawUri, rawUriLen)) {
            return GL_NOTIFICATION_CONTINUE;
        }

        std::string userAgent = get_known_header(rawReq, HttpHeaderUserAgent);
        std::string contentType = get_known_header(rawReq, HttpHeaderContentType);
        std::string contentLength = get_known_header(rawReq, HttpHeaderContentLength);
        std::string transferEnc = get_known_header(rawReq, HttpHeaderTransferEncoding);
        std::string upgrade = get_known_header(rawReq, HttpHeaderUpgrade);

        // Bounded small text body inspection with mandatory InsertEntityBody replay
        std::vector<char> bodyBuf;
        DWORD expectedLen = 0;
        if (should_read_body_for_sidecar(contentType, contentLength, transferEnc, upgrade, cfg.max_body_bytes, expectedLen)) {
            bodyBuf.reserve(expectedLen);
            DWORD remaining = pRequest->GetRemainingEntityBytes();
            if (remaining > 0 && remaining <= cfg.max_body_bytes) {
                char tmp[8192];
                while (bodyBuf.size() < cfg.max_body_bytes) {
                    DWORD read = 0;
                    HRESULT hr = pRequest->ReadEntityBody(tmp, sizeof(tmp), FALSE, &read, nullptr);
                    if (hr == HRESULT_FROM_WIN32(ERROR_HANDLE_EOF) || read == 0) {
                        break;
                    }
                    if (FAILED(hr)) {
                        break;
                    }
                    bodyBuf.insert(bodyBuf.end(), tmp, tmp + read);
                }
                // Replay the exact bytes back into IIS so ASP.NET / Classic ASP / PHP reads them untouched.
                if (!bodyBuf.empty()) {
                    void* replayMem = pHttpContext->AllocateRequestMemory(static_cast<DWORD>(bodyBuf.size()));
                    if (replayMem) {
                        std::memcpy(replayMem, bodyBuf.data(), bodyBuf.size());
                        pRequest->InsertEntityBody(replayMem, static_cast<DWORD>(bodyBuf.size()));
                    }
                }
            }
        }

        SidecarDecision sDec = call_sidecar_inspect(
            cfg, host, method, rawUri, rawUriLen, clientIP, userAgent, contentType, contentLength, bodyBuf);
        if (sDec.block) {
            write_audit_event(cfg.audit_log_path, "BLOCK", sDec.rule_ids.c_str(), clientIP, host, method,
                              rawUri, rawUriLen, sDec.status, "blocked by external waf sidecar");
            write_block_response(pHttpContext, sDec.status, "waf-sidecar");
            return GL_NOTIFICATION_HANDLED;
        }

        return GL_NOTIFICATION_CONTINUE;
    }

    VOID Terminate() override {
        if (g_hWinHttpSession) {
            WinHttpCloseHandle(g_hWinHttpSession);
            g_hWinHttpSession = nullptr;
        }
        delete this;
    }
};

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_hModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
        InitializeCriticalSection(&g_cfgLock);
        InitializeCriticalSection(&g_logLock);
        g_locksInit = true;

        wchar_t modPath[MAX_PATH]{};
        if (GetModuleFileNameW(hinstDLL, modPath, MAX_PATH) > 0) {
            std::wstring p(modPath);
            size_t slash = p.find_last_of(L"\\/");
            if (slash != std::wstring::npos) {
                g_iniPath = p.substr(0, slash + 1) + L"nemesiis_waf.ini";
            }
        }
        if (g_iniPath.empty()) {
            g_iniPath = L"C:\\Program Files\\nemesiis-waf\\nemesiis_waf.ini";
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        if (g_locksInit) {
            DeleteCriticalSection(&g_cfgLock);
            DeleteCriticalSection(&g_logLock);
            g_locksInit = false;
        }
    }
    return TRUE;
}

extern "C" __declspec(dllexport) HRESULT WINAPI RegisterModule(
    DWORD /*dwServerVersion*/,
    IHttpModuleRegistrationInfo* pModuleInfo,
    IHttpServer* /*pGlobalInfo*/
) {
    if (!pModuleInfo) {
        return E_INVALIDARG;
    }

    // Create shared WinHTTP session (reuses Keep-Alive sockets across requests).
    g_hWinHttpSession = WinHttpOpen(
        L"nemesiis-waf/1.0.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );

    auto* pModule = new (std::nothrow) NemesIISWafModule();
    if (!pModule) {
        return E_OUTOFMEMORY;
    }

    HRESULT hr = pModuleInfo->SetGlobalNotifications(pModule, GL_PRE_BEGIN_REQUEST);
    if (FAILED(hr)) {
        pModule->Terminate();
        return hr;
    }
    // Run FIRST before URL Rewrite, StaticFileModule, Classic ASP, and ASP.NET.
    hr = pModuleInfo->SetPriorityForGlobalNotification(GL_PRE_BEGIN_REQUEST, PRIORITY_ALIAS_FIRST);
    if (FAILED(hr)) {
        pModule->Terminate();
        return hr;
    }
    return S_OK;
}
