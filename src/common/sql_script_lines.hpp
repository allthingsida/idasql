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

namespace idasql {

inline std::vector<std::size_t> sql_statement_start_lines(const std::string& script) {
    enum class Lead { Blank, LineComment, BlockComment, Code };
    enum class Lex { Normal, LineComment, BlockComment, SingleQuote, DoubleQuote, Backtick, Bracket };

    std::vector<std::size_t> lines;
    std::string current;
    std::size_t line = 1;
    std::size_t first_nonblank = 0;
    std::size_t first_code = 0;
    Lead lead = Lead::Blank;
    char pending = '\0';
    std::size_t pending_line = 0;
    char block_prev = '\0';

    Lex lex = Lex::Normal;
    char lex_pending = '\0';
    char lex_block_prev = '\0';

    auto start_code = [&](std::size_t at) {
        lead = Lead::Code;
        first_code = at;
        pending = '\0';
    };

    for (const char c : script) {
        const bool blank = std::isspace(static_cast<unsigned char>(c)) != 0;
        if (first_nonblank == 0 && !blank) first_nonblank = line;

        switch (lead) {
            case Lead::Blank:
                if (pending == '-' && c == '-') {
                    lead = Lead::LineComment;
                    pending = '\0';
                } else if (pending == '/' && c == '*') {
                    lead = Lead::BlockComment;
                    pending = '\0';
                    block_prev = '\0';
                } else if (pending != '\0') {
                    start_code(pending_line);
                } else if (!blank) {
                    if (c == '-' || c == '/') {
                        pending = c;
                        pending_line = line;
                    } else {
                        start_code(line);
                    }
                }
                break;
            case Lead::LineComment:
                if (c == '\n') lead = Lead::Blank;
                break;
            case Lead::BlockComment:
                if (block_prev == '*' && c == '/') {
                    lead = Lead::Blank;
                } else {
                    block_prev = c;
                }
                break;
            case Lead::Code:
                break;
        }

        switch (lex) {
            case Lex::Normal:
                if (lex_pending == '-' && c == '-') {
                    lex = Lex::LineComment;
                    lex_pending = '\0';
                } else if (lex_pending == '/' && c == '*') {
                    lex = Lex::BlockComment;
                    lex_pending = '\0';
                    lex_block_prev = '\0';
                } else {
                    lex_pending = '\0';
                    if (c == '-' || c == '/') lex_pending = c;
                    else if (c == '\'') lex = Lex::SingleQuote;
                    else if (c == '"') lex = Lex::DoubleQuote;
                    else if (c == '`') lex = Lex::Backtick;
                    else if (c == '[') lex = Lex::Bracket;
                }
                break;
            case Lex::LineComment:
                if (c == '\n') lex = Lex::Normal;
                break;
            case Lex::BlockComment:
                if (lex_block_prev == '*' && c == '/') {
                    lex = Lex::Normal;
                    lex_block_prev = '\0';
                } else {
                    lex_block_prev = c;
                }
                break;
            case Lex::SingleQuote:
                if (c == '\'') lex = Lex::Normal;
                break;
            case Lex::DoubleQuote:
                if (c == '"') lex = Lex::Normal;
                break;
            case Lex::Backtick:
                if (c == '`') lex = Lex::Normal;
                break;
            case Lex::Bracket:
                if (c == ']') lex = Lex::Normal;
                break;
        }

        current.push_back(c);
        if (c == '\n') ++line;
        if (lex == Lex::Normal && c == ';' && sqlite3_complete(current.c_str())) {
            if (first_nonblank != 0) {
                if (first_code == 0 && pending != '\0') first_code = pending_line;
                lines.push_back(first_code != 0 ? first_code : first_nonblank);
            }
            current.clear();
            first_nonblank = 0;
            first_code = 0;
            lead = Lead::Blank;
            pending = '\0';
            lex = Lex::Normal;
            lex_pending = '\0';
            lex_block_prev = '\0';
        }
    }
    if (first_nonblank != 0) {
        if (first_code == 0 && pending != '\0') first_code = pending_line;
        lines.push_back(first_code != 0 ? first_code : first_nonblank);
    }
    return lines;
}

}
