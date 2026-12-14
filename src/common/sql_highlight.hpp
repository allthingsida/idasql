// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <sqlite3.h>

#include <cctype>
#include <cstddef>
#include <string>
#include <vector>

namespace idasql::sql_highlight {

enum class Style { Keyword, String, Comment, Number, QuotedIdentifier };

struct Span {
    std::size_t start = 0;
    std::size_t len = 0;
    Style style = Style::Keyword;
    bool operator==(const Span& o) const {
        return start == o.start && len == o.len && style == o.style;
    }
};

enum State : int {
    kNormal = 0,
    kBlockComment = 1,
    kString = 2,
    kDoubleQuoted = 3,
    kBracketed = 4,
    kBacktick = 5,
};

namespace detail {

inline bool ident_start(unsigned char c) {
    return std::isalpha(c) != 0 || c == '_' || c >= 0x80;
}

inline bool ident_char(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_' || c == '$' || c >= 0x80;
}

inline std::size_t scan_quoted(const std::string& text, std::size_t i, char quote, bool* closed) {
    const bool doubles = quote != ']';
    while (i < text.size()) {
        if (text[i] == quote) {
            if (doubles && i + 1 < text.size() && text[i + 1] == quote) {
                i += 2;
                continue;
            }
            *closed = true;
            return i + 1;
        }
        ++i;
    }
    *closed = false;
    return i;
}

inline State quoted_state(char quote) {
    switch (quote) {
        case '\'': return kString;
        case '"': return kDoubleQuoted;
        case ']': return kBracketed;
        default: return kBacktick;
    }
}

inline char state_quote(int state) {
    switch (state) {
        case kString: return '\'';
        case kDoubleQuoted: return '"';
        case kBracketed: return ']';
        default: return '`';
    }
}

inline Style quoted_style(char quote) {
    return quote == '\'' ? Style::String : Style::QuotedIdentifier;
}

}

inline int sql_highlight(const std::string& text, int state, std::vector<Span>& spans) {
    using detail::scan_quoted;
    const std::size_t n = text.size();
    std::size_t i = 0;

    if (state == kBlockComment) {
        const std::size_t end = text.find("*/");
        const std::size_t stop = end == std::string::npos ? n : end + 2;
        if (stop > 0) spans.push_back({0, stop, Style::Comment});
        if (end == std::string::npos) return kBlockComment;
        i = stop;
    } else if (state >= kString && state <= kBacktick) {
        const char quote = detail::state_quote(state);
        bool closed = false;
        const std::size_t stop = scan_quoted(text, 0, quote, &closed);
        if (stop > 0) spans.push_back({0, stop, detail::quoted_style(quote)});
        if (!closed) return state;
        i = stop;
    }

    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        const char next = i + 1 < n ? text[i + 1] : '\0';

        if (c == '-' && next == '-') {
            const std::size_t eol = text.find('\n', i);
            const std::size_t stop = eol == std::string::npos ? n : eol;
            spans.push_back({i, stop - i, Style::Comment});
            i = stop;
            continue;
        }
        if (c == '/' && next == '*') {
            const std::size_t end = text.find("*/", i + 2);
            const std::size_t stop = end == std::string::npos ? n : end + 2;
            spans.push_back({i, stop - i, Style::Comment});
            if (end == std::string::npos) return kBlockComment;
            i = stop;
            continue;
        }
        if ((c == 'x' || c == 'X') && next == '\'') {
            bool closed = false;
            const std::size_t stop = scan_quoted(text, i + 2, '\'', &closed);
            spans.push_back({i, stop - i, Style::String});
            if (!closed) return kString;
            i = stop;
            continue;
        }
        if (c == '\'' || c == '"' || c == '[' || c == '`') {
            const char quote = c == '[' ? ']' : static_cast<char>(c);
            bool closed = false;
            const std::size_t stop = scan_quoted(text, i + 1, quote, &closed);
            spans.push_back({i, stop - i, detail::quoted_style(quote)});
            if (!closed) return detail::quoted_state(quote);
            i = stop;
            continue;
        }
        if (std::isdigit(c) != 0 || (c == '.' && std::isdigit(static_cast<unsigned char>(next)) != 0)) {
            std::size_t j = i;
            if (c == '0' && (next == 'x' || next == 'X')) {
                j += 2;
                while (j < n && std::isxdigit(static_cast<unsigned char>(text[j])) != 0) ++j;
            } else {
                while (j < n && (std::isdigit(static_cast<unsigned char>(text[j])) != 0 || text[j] == '.')) ++j;
                if (j < n && (text[j] == 'e' || text[j] == 'E')) {
                    std::size_t k = j + 1;
                    if (k < n && (text[k] == '+' || text[k] == '-')) ++k;
                    if (k < n && std::isdigit(static_cast<unsigned char>(text[k])) != 0) {
                        j = k;
                        while (j < n && std::isdigit(static_cast<unsigned char>(text[j])) != 0) ++j;
                    }
                }
            }
            if (j < n && detail::ident_char(static_cast<unsigned char>(text[j]))) {
                while (j < n && detail::ident_char(static_cast<unsigned char>(text[j]))) ++j;
            } else {
                spans.push_back({i, j - i, Style::Number});
            }
            i = j;
            continue;
        }
        if (detail::ident_start(c)) {
            std::size_t j = i + 1;
            while (j < n && detail::ident_char(static_cast<unsigned char>(text[j]))) ++j;
            if (sqlite3_keyword_check(text.data() + i, static_cast<int>(j - i)) != 0) {
                spans.push_back({i, j - i, Style::Keyword});
            }
            i = j;
            continue;
        }
        if ((c == ':' || c == '@' || c == '$') && detail::ident_start(static_cast<unsigned char>(next))) {
            std::size_t j = i + 1;
            while (j < n && detail::ident_char(static_cast<unsigned char>(text[j]))) ++j;
            i = j;
            continue;
        }
        ++i;
    }
    return kNormal;
}

}
