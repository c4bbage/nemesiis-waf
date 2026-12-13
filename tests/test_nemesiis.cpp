// Deterministic 79-case unit test suite for src/nemesiis_detector.h
// covering all 4 CVE-2026-142748 (NemesIIS) rules across Strict and ObserveQuotes modes.

#include "nemesiis_detector.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

struct TestCase {
    const char* name;
    std::string raw_uri;
    nemesiis::NemesIISMode mode;
    nemesiis::NemesIISAction want_action;
    const char* want_rule;
};

int main() {
    using namespace nemesiis;

    std::vector<TestCase> cases = {
        // --- Ordinary benign traffic (MUST ALLOW) ---
        {"site-root", "/", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"aspx-with-query", "/owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2fmail.example.com%2fowa%2f", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"asmx-post", "/EWS/Exchange.asmx", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"dotted-file-name", "/files/report.v1...final.pdf", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"double-dot-inside-name", "/files/a..b.txt", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"double-dot-in-query", "/dl.aspx?f=a..b.txt", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"ellipsis-in-query", "/search.aspx?q=loading...+please+wait", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"utf8-chinese-path-pct", "/docs/%E5%85%AC%E5%91%8A.aspx", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"utf8-chinese-path-raw", std::string("/docs/\xE5\xAE\x89\xE5\x85\xA8\xE6\x8A\xA5\xE5\x91\x8A_2026.pdf"), NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"quotes-only-in-query-ascii", "/search.aspx?q=%22hello+world%22", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"smart-quotes-only-in-query", "/search.aspx?q=%E2%80%9Chello%E2%80%9D", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"apostrophe-u2019-in-name", "/docs/John%E2%80%99s%20report.docx", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"well-known", "/.well-known/security.txt", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"odata-style-path", "/api/v2.0/Users('u1@example.com')/Messages", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"cookieless-session-alone", "/(S(abcdefghijklmnopqrstuvwx))/default.aspx", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        {"mode-off-allows-all", "/app/../%e2%80%9c", NemesIISMode::Off, NemesIISAction::Allow, nullptr},

        // --- Rule 1: Unicode quotes & line separators in path ---
        {"u201d-pct", "/a/%E2%80%9D/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u201c-pct-lower", "/a/%e2%80%9c/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u201c-raw-utf8", std::string("/app/\xE2\x80\x9Ctest.aspx"), NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u201d-raw-utf8", std::string("/a/\xE2\x80\x9D/x.aspx"), NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"uff02-fullwidth-pct", "/a/%EF%BC%82/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"uff02-fullwidth-raw", std::string("/app/\xEF\xBC\x82test.aspx"), NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u2028-line-sep-pct", "/a/%E2%80%A8/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u2029-para-sep-pct", "/a/%E2%80%A9/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u0085-nel-pct", "/a/%C2%85/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"quote-after-encoded-qmark", "/a%3f/%E2%80%9D/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"quote-with-cookieless-token", "/(X(A))/a/%E2%80%9D/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"chinese-quoted-name-strict", "/files/%E5%85%B3%E4%BA%8E%E2%80%9C%E5%8F%8C%E5%87%8F%E2%80%9D%E7%9A%84%E9%80%9A%E7%9F%A5.pdf", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u-escape-u201d", "/a/%u201d/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u-escape-u201c-upper", "/a/%U201C/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u-escape-u2028", "/a/%u2028/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u-escape-uff02", "/a/%uFF02/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"u-escape-u0085", "/a/%u0085/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},

        // --- Rule 2: Dot-segment & backslash traversal ---
        {"triple-dot-segments", "/a/.../.../.../x/default.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"triple-dot-pct", "/a/%2e%2e%2e/%2E%2E%2E/x/default.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"triple-dot-mixed", "/a/.%2e./b/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"triple-dot-mixed-case", "/A/.../WINDOWS/x/Default.ASPX", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"four-dots", "/a/..../b/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"dotdot-before-query", "/a/b/..?q=1", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"dotdot-at-end", "/a/b/..", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"raw-dotdot-segment", "/a/../b/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"encoded-slash-traversal", "/a/..%2fb/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"backslash-in-path-raw", "/a\\..\\b/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"backslash-in-path-pct", "/a%5c..%5cb/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"query-bs-raw", "/a/x.aspx?p=\\..\\..\\x", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"query-bs-pct", "/a/x.aspx?p=%5c..%5c..%5cx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"query-bs-u-esc", "/a/x.aspx?p=%u005c..%u005c..%u005cx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"query-bs-double-enc", "/a/x.aspx?p=%255c..%255c..%255cx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"query-bs-u-dots", "/a/x.aspx?p=%5c%u002e%u002e%5cx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"u-escape-dots-path", "/a/%u002e%u002e%u002e/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"u-escape-dots-mixed", "/a/.%u002e/b/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"u-escape-bs-path", "/a%u005c..%u005cb/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"u-escape-slash-path", "/a%u002f..%u002fb/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},

        // --- Rule 3: Observe-only ASCII quote & non-UTF-8 / GBK / overlong UTF-8 ---
        {"ascii-quote-pct", "/a/%22/x.aspx", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},
        {"ascii-quote-raw", "/app/\"test\"", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},
        {"gbk-bytes-u201d", "/a/%A1%B1/x.aspx", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},
        {"overlong-utf8-quote", "/a/%C0%A2/x.aspx", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},
        {"legacy-gbk-chinese-path", "/docs/%B9%AB%B8%E6.aspx", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},
        {"raw-invalid-utf8", std::string("/app/\xFF\xFE/test"), NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},

        // --- Combined traits: blocking patch MUST win over observe-only patch ---
        {"ascii-quote-plus-u201d", "/a/%22/%E2%80%9D/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-1-unicode-quotes"},
        {"ascii-quote-plus-traversal", "/a/%22/.../x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-2-dot-traversal"},

        // --- Rule 0: Precision ASP.NET codegen breakout (always blocks in Strict & ObserveQuotes) ---
        {"breakout-ascii-quote-lf", "/a/%22,0)%0a/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-ascii-quote-raw-crlf", "/a/\",12)\r\n/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-ascii-quote-null", "/a/%22,0)%00/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-cp1252-93-nel85", "/a/%93,0)%85/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-cp1252-94-cr", "/a/%94%20,%20123ul%20)%0d/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-fullwidth-all", "/a/%ef%bc%82%ef%bc%8c%ef%bc%90%ef%bc%89%e2%80%a8/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-u-escape-all", "/a/%u0022%u002c%u0030%u0075%u006c%u0029%u000a/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-u-escape-fullwidth", "/a/%uff02%uff0c%uff19%u0025%uff09%u2029/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-vb-suffix-amp", "/a/%22,42&)%c2%85/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-suffix-us", "/a/%e2%80%9d,%207us%20)%20%0a/x.aspx", NemesIISMode::Strict, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        // In ObserveQuotes mode, codegen breakout MUST STILL BLOCK even though benign Chinese quotes pass!
        {"breakout-observe-quotes-blocks-unicode", "/a/%E2%80%9D,0)%0a/x.aspx", NemesIISMode::ObserveQuotes, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-observe-quotes-blocks-ascii", "/a/%22,0)%0a/x.aspx", NemesIISMode::ObserveQuotes, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        {"breakout-observe-quotes-blocks-cp1252", "/a/%94,1i)%85/x.aspx", NemesIISMode::ObserveQuotes, NemesIISAction::Block, "nemesiis-0-codegen-breakout"},
        // Breakout pattern ONLY in query string must NOT trigger Rule 0
        {"breakout-in-query-only-benign", "/search.aspx?q=%22,0)%0a", NemesIISMode::Strict, NemesIISAction::Allow, nullptr},
        // ASCII quote + ",0)" WITHOUT terminator falls through to Rule 3 observe, NOT Rule 0 block
        {"ascii-quote-comma-no-terminator", "/a/%22,0)/x.aspx", NemesIISMode::Strict, NemesIISAction::Observe, "nemesiis-3-observe"},

        // --- ObserveQuotes lenient mode ---
        {"observe-quotes-chinese-name", "/files/%E5%85%B3%E4%BA%8E%E2%80%9C%E5%8F%8C%E5%87%8F%E2%80%9D%E7%9A%84%E9%80%9A%E7%9F%A5.pdf", NemesIISMode::ObserveQuotes, NemesIISAction::Observe, "nemesiis-1-unicode-quotes"},
        {"observe-quotes-still-blocks-traversal", "/a/.../.../x/default.aspx", NemesIISMode::ObserveQuotes, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
        {"observe-quotes-quote-plus-traversal-blocks", "/a/%E2%80%9D/.../x.aspx", NemesIISMode::ObserveQuotes, NemesIISAction::Block, "nemesiis-2-dot-traversal"},
    };

    int failed = 0;
    for (const auto& tc : cases) {
        NemesIISResult got = inspect_nemesiis_raw_uri(tc.raw_uri.data(), tc.raw_uri.size(), tc.mode);
        bool rule_ok = (tc.want_rule == nullptr && got.rule_id == nullptr) ||
                       (tc.want_rule != nullptr && got.rule_id != nullptr && std::strcmp(tc.want_rule, got.rule_id) == 0);
        if (got.action != tc.want_action || !rule_ok) {
            std::fprintf(stderr, "FAIL [%s]: got action=%d rule=%s, want action=%d rule=%s\n",
                         tc.name, static_cast<int>(got.action), got.rule_id ? got.rule_id : "null",
                         static_cast<int>(tc.want_action), tc.want_rule ? tc.want_rule : "null");
            ++failed;
        }
    }
    if (failed > 0) {
        std::fprintf(stderr, "%d/%zu tests FAILED\n", failed, cases.size());
        return 1;
    }
    std::printf("PASS: all %zu NemesIIS C++ detector tests passed!\n", cases.size());
    return 0;
}
