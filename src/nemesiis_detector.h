#pragma once

// nemesiis-waf — NemesIIS (CVE-2026-142748) Deterministic Raw-URI Detector
//
// Zero-allocation, O(N) single-pass byte scanner (ReDoS-proof) implementing 4-rule defense-in-depth
// against CVE-2026-142748 codegen breakout, Unicode quotes/line separators, and traversal.
//
// Designed to run on HTTP.sys raw un-normalized pRawUrl inside IIS GL_PRE_BEGIN_REQUEST
// (Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016+ — IIS 7.0 through 10.0)
// BEFORE IIS URL normalization, URL Rewrite, Classic ASP, or ASP.NET handler dispatch.

#include <cstddef>
#include <cstdint>

namespace nemesiis {

enum class NemesIISMode {
    Off = 0,
    Strict = 1,         // Block Unicode quotes/line-seps + dot/backslash traversal; observe ASCII quote / non-UTF8
    ObserveQuotes = 2,  // Observe Unicode quotes/line-seps; block dot/backslash traversal; observe ASCII quote / non-UTF8
};

enum class NemesIISAction {
    Allow = 0,
    Observe = 1,
    Block = 2,
};

struct NemesIISResult {
    NemesIISAction action;
    const char* rule_id;
    const char* reason;
};

namespace detail {

inline bool is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline unsigned char to_lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<unsigned char>(c + ('a' - 'A'));
    }
    return c;
}

inline bool match_ci(const char* buf, size_t len, size_t pos, const char* lit, size_t lit_len) {
    if (pos + lit_len > len) {
        return false;
    }
    for (size_t i = 0; i < lit_len; ++i) {
        if (to_lower_ascii(static_cast<unsigned char>(buf[pos + i])) !=
            to_lower_ascii(static_cast<unsigned char>(lit[i]))) {
            return false;
        }
    }
    return true;
}

// Match a slash or backslash token in raw path: /, \, %2f, %5c, %u002f, %u005c.
// Returns token length (0 if no match).
inline size_t match_path_sep(const char* buf, size_t len, size_t pos) {
    if (pos >= len) return 0;
    char c = buf[pos];
    if (c == '/' || c == '\\') return 1;
    if (c == '%') {
        if (match_ci(buf, len, pos, "%2f", 3) || match_ci(buf, len, pos, "%5c", 3)) return 3;
        if (match_ci(buf, len, pos, "%u002f", 6) || match_ci(buf, len, pos, "%u005c", 6)) return 6;
    }
    return 0;
}

// Match a backslash token anywhere in full URI: \, %5c, %255c, %u005c.
inline size_t match_backslash(const char* buf, size_t len, size_t pos) {
    if (pos >= len) return 0;
    if (buf[pos] == '\\') return 1;
    if (buf[pos] == '%') {
        if (match_ci(buf, len, pos, "%5c", 3)) return 3;
        if (match_ci(buf, len, pos, "%255c", 5)) return 5;
        if (match_ci(buf, len, pos, "%u005c", 6)) return 6;
    }
    return 0;
}

// Match a dot token: ., %2e, %u002e (plus %252e when allow_double_enc=true).
inline size_t match_dot(const char* buf, size_t len, size_t pos, bool allow_double_enc) {
    if (pos >= len) return 0;
    if (buf[pos] == '.') return 1;
    if (buf[pos] == '%') {
        if (match_ci(buf, len, pos, "%2e", 3)) return 3;
        if (allow_double_enc && match_ci(buf, len, pos, "%252e", 5)) return 5;
        if (match_ci(buf, len, pos, "%u002e", 6)) return 6;
    }
    return 0;
}

inline int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

// Allocation-free streaming validator: percent-decodes %XX bytes in raw path and
// verifies the resulting byte stream is strictly valid UTF-8 (catches GBK %A1%B1,
// overlong UTF-8 %C0%A2, surrogates, and raw non-UTF-8 bytes with zero heap allocs).
inline bool is_percent_decoded_valid_utf8(const char* buf, size_t len) {
    auto next_byte = [&](size_t& pos, unsigned char& out) -> bool {
        if (pos >= len) return false;
        if (buf[pos] == '%' && pos + 2 < len) {
            int hi = hex_val(static_cast<unsigned char>(buf[pos + 1]));
            int lo = hex_val(static_cast<unsigned char>(buf[pos + 2]));
            if (hi >= 0 && lo >= 0) {
                out = static_cast<unsigned char>((hi << 4) | lo);
                pos += 3;
                return true;
            }
        }
        out = static_cast<unsigned char>(buf[pos]);
        ++pos;
        return true;
    };

    size_t i = 0;
    unsigned char c = 0;
    while (next_byte(i, c)) {
        if (c < 0x80) {
            continue;
        } else if (c >= 0xC2 && c <= 0xDF) {
            unsigned char c1 = 0;
            if (!next_byte(i, c1) || (c1 & 0xC0) != 0x80) return false;
        } else if (c >= 0xE0 && c <= 0xEF) {
            unsigned char c1 = 0, c2 = 0;
            if (!next_byte(i, c1) || !next_byte(i, c2)) return false;
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
            if (c == 0xE0 && c1 < 0xA0) return false; // overlong
            if (c == 0xED && c1 >= 0xA0) return false; // UTF-16 surrogate
        } else if (c >= 0xF0 && c <= 0xF4) {
            unsigned char c1 = 0, c2 = 0, c3 = 0;
            if (!next_byte(i, c1) || !next_byte(i, c2) || !next_byte(i, c3)) return false;
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
            if (c == 0xF0 && c1 < 0x90) return false; // overlong
            if (c == 0xF4 && c1 > 0x8F) return false; // > U+10FFFF
        } else {
            return false;
        }
    }
    return true;
}

// Streaming byte/escape helpers for Rule 0 (ASP.NET codegen breakout grammar):
//   quote ( " | \x93 | \x94 | U+201C | U+201D | U+FF02 )
//   whitespace*
//   comma ( , | U+FF0C )
//   whitespace*
//   digits+ ( 0-9 | U+FF10-U+FF19 )
//   optional integer suffix ( [u]?[sil] | % | & )
//   whitespace*
//   close-paren ( ) | U+FF09 )
//   horizontal-whitespace*
//   line/null terminator ( \0 | \r | \n | \x85 | U+0085 | U+2028 | U+2029 )
//
// Every token matches raw UTF-8/single-byte, %XX percent-encoding, and IIS %uXXXX encoding
// with zero heap allocations and strict O(N) bounded scan.

inline bool peek_decoded_byte(const char* buf, size_t len, size_t pos, unsigned char& out_byte, size_t& out_step) {
    if (pos >= len) return false;
    if (buf[pos] == '%' && pos + 2 < len) {
        int hi = hex_val(static_cast<unsigned char>(buf[pos + 1]));
        int lo = hex_val(static_cast<unsigned char>(buf[pos + 2]));
        if (hi >= 0 && lo >= 0) {
            out_byte = static_cast<unsigned char>((hi << 4) | lo);
            out_step = 3;
            return true;
        }
    }
    out_byte = static_cast<unsigned char>(buf[pos]);
    out_step = 1;
    return true;
}

inline bool match_u_hex4(const char* buf, size_t len, size_t pos, uint16_t& out_cp) {
    if (pos + 6 > len) return false;
    if (buf[pos] != '%' || (buf[pos + 1] != 'u' && buf[pos + 1] != 'U')) return false;
    int h0 = hex_val(static_cast<unsigned char>(buf[pos + 2]));
    int h1 = hex_val(static_cast<unsigned char>(buf[pos + 3]));
    int h2 = hex_val(static_cast<unsigned char>(buf[pos + 4]));
    int h3 = hex_val(static_cast<unsigned char>(buf[pos + 5]));
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
    out_cp = static_cast<uint16_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return true;
}

// Match 3-byte UTF-8 sequence where each byte may be raw or %XX encoded.
inline size_t match_utf8_3(const char* buf, size_t len, size_t pos, unsigned char e0, unsigned char e1, unsigned char e2_min, unsigned char e2_max) {
    unsigned char b0 = 0, b1 = 0, b2 = 0;
    size_t s0 = 0, s1 = 0, s2 = 0;
    if (!peek_decoded_byte(buf, len, pos, b0, s0) || b0 != e0) return 0;
    if (!peek_decoded_byte(buf, len, pos + s0, b1, s1) || b1 != e1) return 0;
    if (!peek_decoded_byte(buf, len, pos + s0 + s1, b2, s2) || b2 < e2_min || b2 > e2_max) return 0;
    return s0 + s1 + s2;
}

// Match 2-byte UTF-8 sequence where each byte may be raw or %XX encoded.
inline size_t match_utf8_2(const char* buf, size_t len, size_t pos, unsigned char e0, unsigned char e1) {
    unsigned char b0 = 0, b1 = 0;
    size_t s0 = 0, s1 = 0;
    if (!peek_decoded_byte(buf, len, pos, b0, s0) || b0 != e0) return 0;
    if (!peek_decoded_byte(buf, len, pos + s0, b1, s1) || b1 != e1) return 0;
    return s0 + s1;
}

inline size_t match_breakout_quote(const char* buf, size_t len, size_t pos) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp == 0x0022 || cp == 0x201C || cp == 0x201D || cp == 0xFF02) return 6;
    }
    if (size_t n = match_utf8_3(buf, len, pos, 0xE2, 0x80, 0x9C, 0x9D)) return n;
    if (size_t n = match_utf8_3(buf, len, pos, 0xEF, 0xBC, 0x82, 0x82)) return n;
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step)) {
        if (b == '"' || b == 0x93 || b == 0x94) return step;
    }
    return 0;
}

inline size_t match_ws_char(const char* buf, size_t len, size_t pos, bool include_crlf) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp == 0x0020 || cp == 0x0009 || cp == 0x000B || cp == 0x000C) return 6;
        if (include_crlf && (cp == 0x000A || cp == 0x000D)) return 6;
    }
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step)) {
        if (b == ' ' || b == '\t' || b == '\v' || b == '\f') return step;
        if (include_crlf && (b == '\r' || b == '\n')) return step;
    }
    return 0;
}

inline void skip_ws(const char* buf, size_t len, size_t& pos, bool include_crlf) {
    while (pos < len) {
        size_t n = match_ws_char(buf, len, pos, include_crlf);
        if (n == 0) break;
        pos += n;
    }
}

inline size_t match_breakout_comma(const char* buf, size_t len, size_t pos) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp == 0x002C || cp == 0xFF0C) return 6;
    }
    if (size_t n = match_utf8_3(buf, len, pos, 0xEF, 0xBC, 0x8C, 0x8C)) return n;
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step) && b == ',') return step;
    return 0;
}

inline size_t match_breakout_digit(const char* buf, size_t len, size_t pos) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if ((cp >= 0x0030 && cp <= 0x0039) || (cp >= 0xFF10 && cp <= 0xFF19)) return 6;
    }
    if (size_t n = match_utf8_3(buf, len, pos, 0xEF, 0xBC, 0x90, 0x99)) return n;
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step) && b >= '0' && b <= '9') return step;
    return 0;
}

inline size_t match_ascii_ci_token(const char* buf, size_t len, size_t pos, unsigned char lower_target) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp < 0x80 && to_lower_ascii(static_cast<unsigned char>(cp)) == lower_target) return 6;
    }
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step) && to_lower_ascii(b) == lower_target) return step;
    return 0;
}

inline size_t match_breakout_int_suffix(const char* buf, size_t len, size_t pos) {
    // Optional 'u' followed by [s|i|l], OR '%' or '&'
    if (size_t u_len = match_ascii_ci_token(buf, len, pos, 'u')) {
        size_t next = pos + u_len;
        if (size_t t = match_ascii_ci_token(buf, len, next, 's')) return u_len + t;
        if (size_t t = match_ascii_ci_token(buf, len, next, 'i')) return u_len + t;
        if (size_t t = match_ascii_ci_token(buf, len, next, 'l')) return u_len + t;
    }
    if (size_t t = match_ascii_ci_token(buf, len, pos, 's')) return t;
    if (size_t t = match_ascii_ci_token(buf, len, pos, 'i')) return t;
    if (size_t t = match_ascii_ci_token(buf, len, pos, 'l')) return t;
    if (size_t t = match_ascii_ci_token(buf, len, pos, '%')) return t;
    if (size_t t = match_ascii_ci_token(buf, len, pos, '&')) return t;
    return 0;
}

inline size_t match_breakout_rparen(const char* buf, size_t len, size_t pos) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp == 0x0029 || cp == 0xFF09) return 6;
    }
    if (size_t n = match_utf8_3(buf, len, pos, 0xEF, 0xBC, 0x89, 0x89)) return n;
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step) && b == ')') return step;
    return 0;
}

inline size_t match_breakout_terminator(const char* buf, size_t len, size_t pos) {
    uint16_t cp = 0;
    if (match_u_hex4(buf, len, pos, cp)) {
        if (cp == 0x0000 || cp == 0x000A || cp == 0x000D || cp == 0x0085 || cp == 0x2028 || cp == 0x2029) {
            return 6;
        }
    }
    if (size_t n = match_utf8_2(buf, len, pos, 0xC2, 0x85)) return n;
    if (size_t n = match_utf8_3(buf, len, pos, 0xE2, 0x80, 0xA8, 0xA9)) return n;
    unsigned char b = 0;
    size_t step = 0;
    if (peek_decoded_byte(buf, len, pos, b, step)) {
        if (b == 0x00 || b == '\r' || b == '\n' || b == 0x85) return step;
    }
    return 0;
}

// Rule 0 (Precision CVE-2026-142748 ASP.NET codegen breakout — always blocks in both Strict & ObserveQuotes):
// Catches ASCII ", CP1252 \x93/\x94, and Unicode quotes followed by ,<digits>[suffix])<terminator>.
inline bool has_codegen_breakout_in_path(const char* path, size_t path_len) {
    for (size_t i = 0; i < path_len; ++i) {
        size_t q_len = match_breakout_quote(path, path_len, i);
        if (q_len == 0) continue;

        size_t cur = i + q_len;
        skip_ws(path, path_len, cur, true);

        size_t comma_len = match_breakout_comma(path, path_len, cur);
        if (comma_len == 0) continue;
        cur += comma_len;

        skip_ws(path, path_len, cur, true);

        int digits = 0;
        while (cur < path_len) {
            size_t d_len = match_breakout_digit(path, path_len, cur);
            if (d_len == 0) break;
            cur += d_len;
            ++digits;
        }
        if (digits == 0) continue;

        cur += match_breakout_int_suffix(path, path_len, cur);
        skip_ws(path, path_len, cur, true);

        size_t rp_len = match_breakout_rparen(path, path_len, cur);
        if (rp_len == 0) continue;
        cur += rp_len;

        // Skip horizontal whitespace only so we never swallow \r or \n before matching the terminator.
        skip_ws(path, path_len, cur, false);
        if (match_breakout_terminator(path, path_len, cur) > 0) {
            return true;
        }
    }
    return false;
}

// Rule 1: Unicode quotes & line separators in raw path (before '?'):
// U+201C (E2 80 9C), U+201D (E2 80 9D), U+2028 (E2 80 A8), U+2029 (E2 80 A9),
// U+FF02 (EF BC 82), U+0085 (C2 85) — in raw UTF-8, %XX, or IIS %uXXXX form.
inline bool has_unicode_quotes_in_path(const char* path, size_t path_len) {
    for (size_t i = 0; i < path_len; ++i) {
        unsigned char c = static_cast<unsigned char>(path[i]);
        // Raw UTF-8 sequences
        if (c == 0xE2 && i + 2 < path_len) {
            unsigned char b1 = static_cast<unsigned char>(path[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(path[i + 2]);
            if (b1 == 0x80 && (b2 == 0x9C || b2 == 0x9D || b2 == 0xA8 || b2 == 0xA9)) {
                return true;
            }
        } else if (c == 0xEF && i + 2 < path_len) {
            if (static_cast<unsigned char>(path[i + 1]) == 0xBC &&
                static_cast<unsigned char>(path[i + 2]) == 0x82) {
                return true;
            }
        } else if (c == 0xC2 && i + 1 < path_len) {
            if (static_cast<unsigned char>(path[i + 1]) == 0x85) {
                return true;
            }
        } else if (c == '%') {
            // Percent-encoded UTF-8
            if (match_ci(path, path_len, i, "%e2%80%9c", 9) ||
                match_ci(path, path_len, i, "%e2%80%9d", 9) ||
                match_ci(path, path_len, i, "%e2%80%a8", 9) ||
                match_ci(path, path_len, i, "%e2%80%a9", 9) ||
                match_ci(path, path_len, i, "%ef%bc%82", 9) ||
                match_ci(path, path_len, i, "%c2%85", 6)) {
                return true;
            }
            // IIS-specific %uXXXX encoding
            if (match_ci(path, path_len, i, "%u201c", 6) ||
                match_ci(path, path_len, i, "%u201d", 6) ||
                match_ci(path, path_len, i, "%uff02", 6) ||
                match_ci(path, path_len, i, "%u2028", 6) ||
                match_ci(path, path_len, i, "%u2029", 6) ||
                match_ci(path, path_len, i, "%u0085", 6)) {
                return true;
            }
        }
    }
    return false;
}

// Rule 2: Path dot segments (../, .../, ..\, ..?, trailing ..) AND full-URI backslash traversal (\.. or ..\).
inline bool has_dot_or_backslash_traversal(const char* raw_uri, size_t uri_len, size_t path_len) {
    // 2a. Path dot segments: <sep><dot>{2,}(<sep> | '?' | end-of-path)
    for (size_t i = 0; i < path_len; ++i) {
        size_t sep_len = match_path_sep(raw_uri, path_len, i);
        if (sep_len == 0) continue;
        size_t cur = i + sep_len;
        int dots = 0;
        while (cur < path_len) {
            size_t d_len = match_dot(raw_uri, path_len, cur, false);
            if (d_len == 0) break;
            cur += d_len;
            ++dots;
        }
        if (dots >= 2) {
            if (cur == path_len) {
                return true; // followed by '?' or end of URI
            }
            if (match_path_sep(raw_uri, path_len, cur) > 0) {
                return true;
            }
        }
    }

    // 2b. Full-URI backslash traversal: (<bs><dot>{2,}) OR (<dot>{2,}<bs>)
    for (size_t i = 0; i < uri_len; ++i) {
        size_t bs_len = match_backslash(raw_uri, uri_len, i);
        if (bs_len > 0) {
            size_t cur = i + bs_len;
            int dots = 0;
            while (cur < uri_len) {
                size_t d_len = match_dot(raw_uri, uri_len, cur, true);
                if (d_len == 0) break;
                cur += d_len;
                ++dots;
            }
            if (dots >= 2) return true;
        }

        size_t d1 = match_dot(raw_uri, uri_len, i, true);
        if (d1 > 0) {
            size_t cur = i + d1;
            int dots = 1;
            while (cur < uri_len) {
                size_t d_len = match_dot(raw_uri, uri_len, cur, true);
                if (d_len == 0) break;
                cur += d_len;
                ++dots;
            }
            if (dots >= 2 && cur < uri_len && match_backslash(raw_uri, uri_len, cur) > 0) {
                return true;
            }
        }
    }
    return false;
}

// Rule 3 (observe only): ASCII double quote (", %22, %u0022) or invalid UTF-8 bytes in raw path.
inline bool has_ascii_quote_or_invalid_utf8_in_path(const char* path, size_t path_len) {
    for (size_t i = 0; i < path_len; ++i) {
        char c = path[i];
        if (c == '"') return true;
        if (c == '%') {
            if (match_ci(path, path_len, i, "%22", 3) || match_ci(path, path_len, i, "%u0022", 6)) {
                return true;
            }
        }
        // Raw UTF-8 replacement char U+FFFD (EF BF BD)
        if (static_cast<unsigned char>(c) == 0xEF && i + 2 < path_len &&
            static_cast<unsigned char>(path[i + 1]) == 0xBF &&
            static_cast<unsigned char>(path[i + 2]) == 0xBD) {
            return true;
        }
    }
    return !is_percent_decoded_valid_utf8(path, path_len);
}

} // namespace detail

inline NemesIISResult inspect_nemesiis_raw_uri(const char* raw_uri, size_t uri_len, NemesIISMode mode) {
    if (mode == NemesIISMode::Off || raw_uri == nullptr || uri_len == 0) {
        return {NemesIISAction::Allow, nullptr, nullptr};
    }

    // Split raw path before '?'
    size_t path_len = uri_len;
    for (size_t i = 0; i < uri_len; ++i) {
        if (raw_uri[i] == '?') {
            path_len = i;
            break;
        }
    }

    // Priority 5: Precision ASP.NET codegen breakout grammar (always blocks in Strict & ObserveQuotes)
    if (detail::has_codegen_breakout_in_path(raw_uri, path_len)) {
        return {NemesIISAction::Block, "nemesiis-0-codegen-breakout",
                "CVE-2026-142748 NemesIIS: ASP.NET codegen quote/comma/paren/terminator breakout in raw URI path"};
    }

    // Priority 10: Unicode quotes & line separators in path
    if (detail::has_unicode_quotes_in_path(raw_uri, path_len)) {
        if (mode == NemesIISMode::Strict) {
            return {NemesIISAction::Block, "nemesiis-1-unicode-quotes",
                    "CVE-2026-142748 NemesIIS: Unicode quote/line-separator in raw URI path"};
        }
        // In ObserveQuotes mode, still check Priority 11 traversal (which MUST block!) before returning Observe.
        if (detail::has_dot_or_backslash_traversal(raw_uri, uri_len, path_len)) {
            return {NemesIISAction::Block, "nemesiis-2-dot-traversal",
                    "CVE-2026-142748 NemesIIS: dot-segment or backslash traversal in raw URI"};
        }
        return {NemesIISAction::Observe, "nemesiis-1-unicode-quotes",
                "CVE-2026-142748 NemesIIS (observe): Unicode quote/line-separator in raw URI path"};
    }

    // Priority 11: Dot-segment and backslash traversal
    if (detail::has_dot_or_backslash_traversal(raw_uri, uri_len, path_len)) {
        return {NemesIISAction::Block, "nemesiis-2-dot-traversal",
                "CVE-2026-142748 NemesIIS: dot-segment or backslash traversal in raw URI"};
    }

    // Priority 90: Observe ASCII quotes / non-UTF-8 bytes in path
    if (detail::has_ascii_quote_or_invalid_utf8_in_path(raw_uri, path_len)) {
        return {NemesIISAction::Observe, "nemesiis-3-observe",
                "CVE-2026-142748 NemesIIS (observe): ASCII quote or non-UTF8 byte in raw URI path"};
    }

    return {NemesIISAction::Allow, nullptr, nullptr};
}

} // namespace nemesiis
