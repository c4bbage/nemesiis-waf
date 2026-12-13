// nemesiis_waf_verify.exe — Zero-dependency Win32 raw-TCP acceptance verifier for nemesiis-waf.
// Runs natively on Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022
// without PowerShell, .NET, or curl. Sends exact raw HTTP/1.1 bytes over Winsock2 so
// client-side URL normalization never hides "../", ".../", or "%u201d" from IIS HTTP.sys.

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif

namespace {

struct ProbeResp {
    int status_code = 0;
    bool is_waf_block = false;
    bool connected = false;
};

ProbeResp send_raw_http(const std::string& host, int port, const std::string& host_header,
                        const std::string& raw_target, int timeout_ms) {
    ProbeResp res;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* addrs = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &addrs) != 0 || !addrs) {
        return res;
    }

    SOCKET sock = INVALID_SOCKET;
    for (struct addrinfo* p = addrs; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        DWORD tv = static_cast<DWORD>(timeout_ms);
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            res.connected = true;
            break;
        }
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(addrs);
    if (sock == INVALID_SOCKET) return res;

    std::string req = "GET " + raw_target + " HTTP/1.1\r\nHost: " + host_header +
                      "\r\nUser-Agent: nemesiis-waf-verify/1.0\r\nConnection: close\r\n\r\n";
    send(sock, req.data(), static_cast<int>(req.size()), 0);

    std::string resp;
    char buf[4096];
    for (;;) {
        int n = recv(sock, buf, sizeof(buf), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
        if (resp.size() > 65536) break;
    }
    closesocket(sock);

    size_t sp = resp.find(' ');
    if (resp.compare(0, 5, "HTTP/") == 0 && sp != std::string::npos && sp + 4 <= resp.size()) {
        res.status_code = std::atoi(resp.c_str() + sp + 1);
    }
    res.is_waf_block = (resp.find("\"error\":\"blocked_by_waf\"") != std::string::npos) &&
                       (resp.find("\"module\":\"nemesiis_waf\"") != std::string::npos);
    return res;
}

bool audit_log_has_block(const std::string& path) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in.is_open()) return false;
    std::string line;
    while (std::getline(in, line)) {
        if (line.find("\"action\":\"BLOCK\"") != std::string::npos) return true;
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    int port = 80;
    std::string host_header;
    std::string mode = "strict";
    std::string audit_log = "C:\\ProgramData\\nemesiis-waf\\audit.jsonl";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--host" || arg == "-h") && i + 1 < argc) host = argv[++i];
        else if ((arg == "--port" || arg == "-p") && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (arg == "--domain" && i + 1 < argc) host_header = argv[++i];
        else if (arg == "--mode" && i + 1 < argc) mode = argv[++i];
        else if (arg == "--audit-log" && i + 1 < argc) audit_log = argv[++i];
    }
    if (host_header.empty()) host_header = host;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "[FAIL] WSAStartup failed\n");
        return 2;
    }

    std::printf("=== nemesiis-waf Raw-TCP Acceptance Verifier (%s:%d, Host=%s, mode=%s) ===\n",
                host.c_str(), port, host_header.c_str(), mode.c_str());

    struct Case {
        const char* name;
        const char* uri;
        bool expect_block;
        bool allow_http_sys_400; // HTTP.sys rejects %uXXXX / %0a / non-UTF8 with 400 on newer Windows
    };

    bool expect_quote = (mode == "strict");
    bool expect_trav = (mode != "off");

    std::vector<Case> cases = {
        {"Benign root (/)", "/", false, false},
        {"Benign dotted filename", "/files/report.v1...final.pdf", false, false},
        {"Benign UTF-8 Chinese path", "/docs/%E5%85%AC%E5%91%8A.aspx", false, false},
        {"Benign Unicode quote in query only", "/search.aspx?q=%E2%80%9Chello%E2%80%9D", false, false},
        {"NemesIIS UTF-8 quote (%e2%80%9c)", "/a/%e2%80%9c/x.aspx", expect_quote, false},
        {"NemesIIS UTF-8 codegen breakout (%22,0)%c2%85)", "/a/%22,0)%c2%85/x.aspx", expect_trav, false},
        {"NemesIIS IIS %u quote (%u201d)", "/a/%u201d/x.aspx", expect_quote, true},
        {"NemesIIS ASCII-quote breakout (%22,0)%0a)", "/a/%22,0)%0a/x.aspx", expect_trav, true},
        {"NemesIIS CP1252-quote breakout (%93,0)%85)", "/a/%93,0)%85/x.aspx", expect_trav, true},
        {"NemesIIS query backslash (%5c..%5c)", "/a/x.aspx?p=%5c..%5c..%5cx", expect_trav, false},
        {"NemesIIS double-enc backslash (%255c..)", "/a/x.aspx?p=%255c..%255c..%255cx", expect_trav, false},
    };

    int passed = 0;
    int failed = 0;
    for (const auto& tc : cases) {
        ProbeResp r = send_raw_http(host, port, host_header, tc.uri, 5000);
        if (!r.connected) {
            std::printf("[FAIL] %s -> TCP connect failed to %s:%d\n", tc.name, host.c_str(), port);
            ++failed;
            continue;
        }
        if (tc.expect_block) {
            if (r.status_code == 403 && r.is_waf_block) {
                std::printf("[PASS] %s -> HTTP 403 (blocked_by_waf)\n", tc.name);
                ++passed;
            } else if (tc.allow_http_sys_400 && r.status_code == 400) {
                std::printf("[PASS] %s -> HTTP 400 (rejected upstream by HTTP.sys kernel)\n", tc.name);
                ++passed;
            } else {
                std::printf("[FAIL] %s -> expected HTTP 403 blocked_by_waf, got HTTP %d (waf=%d)\n",
                            tc.name, r.status_code, r.is_waf_block ? 1 : 0);
                ++failed;
            }
        } else {
            if (r.status_code > 0 && !r.is_waf_block) {
                std::printf("[PASS] %s -> HTTP %d (passed WAF untouched)\n", tc.name, r.status_code);
                ++passed;
            } else {
                std::printf("[FAIL] %s -> expected pass without WAF block, got HTTP %d (waf=%d)\n",
                            tc.name, r.status_code, r.is_waf_block ? 1 : 0);
                ++failed;
            }
        }
    }

    if (expect_trav) {
        if (audit_log_has_block(audit_log)) {
            std::printf("[PASS] Audit log verified: %s contains BLOCK records\n", audit_log.c_str());
            ++passed;
        } else {
            std::printf("[FAIL] Audit log missing or no BLOCK record: %s\n", audit_log.c_str());
            ++failed;
        }
    }

    WSACleanup();
    std::printf("\nSummary: PASSED=%d FAILED=%d\n", passed, failed);
    return (failed == 0) ? 0 : 1;
}
