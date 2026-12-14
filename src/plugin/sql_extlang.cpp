// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <idasql/platform.hpp>

#include <cstddef>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include <idasql/platform_undef.hpp>

// clang-format off
#ifdef _WIN32
#include <xsql/json.hpp>
#include <ida.hpp>
#include <fpro.h>
#include <kernwin.hpp>
#include <expr.hpp>
#include <idasql/database.hpp>
#else
#include <ida.hpp>
#include <fpro.h>
#include <kernwin.hpp>
#include <expr.hpp>
#include <idasql/database.hpp>
#include <xsql/json.hpp>
#endif
// clang-format on

#include "sql_extlang.hpp"

#include "../common/sql_highlight.hpp"
#include "../common/sql_script.hpp"
#include "../common/sql_script_lines.hpp"
#include "../lib/src/checkpoints.hpp"
#include "../lib/src/ida_compat.hpp"
#include <xsql/query_script.hpp>

#if IDASQL_HAS_EXTLANG_ICON
#include "sql_extlang_icon.h"
#endif

namespace idasql {
namespace sql_extlang {
namespace {

constexpr int kMaxDepth = 8;
thread_local int t_depth = 0;

Host g_host;
bool g_installed = false;
int g_icon = 0;

struct BatchGuard {
    bool prev;
    BatchGuard() : prev(batch) { batch = true; }
    ~BatchGuard() { batch = prev; }
};

struct DepthGuard {
    DepthGuard() { ++t_depth; }
    ~DepthGuard() { --t_depth; }
    DepthGuard(const DepthGuard&) = delete;
    DepthGuard& operator=(const DepthGuard&) = delete;
};

void set_error(qstring* errbuf, const std::string& text) {
    if (errbuf != nullptr) *errbuf = text.c_str();
}

std::string failure_reason(const xsql::ScriptResult& result, const std::string& script) {
    if (!result.parse_error.empty()) return "SQL parse error: " + result.parse_error;
    if (!result.first_error_index.has_value()) return "SQL script failed";
    const std::size_t idx = *result.first_error_index;
    std::string error = "SQL script failed";
    for (const auto& s : result.results) {
        if (s.statement_index == idx) {
            error = s.error;
            break;
        }
    }
    const std::vector<std::size_t> lines = sql_statement_start_lines(script);
    std::ostringstream out;
    out << "statement " << (idx + 1);
    if (idx < lines.size()) out << " (line " << lines[idx] << ")";
    out << ": " << error;
    return out.str();
}

bool run_script(const std::string& script, qstring* errbuf) {
    if (!is_main_thread()) {
        set_error(errbuf, "SQL scripts run on IDA's main thread only");
        return false;
    }
    if (g_host.engine == nullptr) {
        set_error(errbuf, "idasql has no database open");
        return false;
    }
    if (g_host.is_closing && g_host.is_closing()) {
        set_error(errbuf, "idasql is not available (IDA is closing)");
        return false;
    }
    if (t_depth >= kMaxDepth) {
        set_error(errbuf, "SQL scripts nested too deep (max " + std::to_string(kMaxDepth) + ")");
        return false;
    }
    DepthGuard depth;
    BatchGuard batch_guard;

    QueryEngine& engine = *g_host.engine;
    xsql::ScriptResult result;
    {
        checkpoints::ScriptScope scope(script, &engine.database());
        result = run_sql_script(engine, script, with_default_timeout({}));
    }
    if (result.statement_count > 0 || !result.parse_error.empty()) {
        msg("%s\n", xsql::script_result_to_text(result).c_str());
    }
    if (!result.success && (result.statement_count > 0 || !result.parse_error.empty())) {
        set_error(errbuf, failure_reason(result, script));
        return false;
    }
    return true;
}

bool idaapi sql_compile_file(const char* file, const char* , qstring* errbuf) {
    if (file == nullptr || *file == '\0') {
        set_error(errbuf, "no SQL file given");
        return false;
    }
    FILE* fp = qfopen(file, "rb");
    if (fp == nullptr) {
        set_error(errbuf, std::string("cannot read ") + file);
        return false;
    }
    struct FileCloser {
        FILE* f;
        ~FileCloser() { qfclose(f); }
    } closer{fp};
    std::string text;
    char buf[4096];
    for (;;) {
        const ssize_t n = qfread(fp, buf, sizeof(buf));
        if (n < 0) {
            set_error(errbuf, std::string("cannot read ") + file);
            return false;
        }
        if (n == 0) break;
        text.append(buf, static_cast<std::size_t>(n));
    }
    return run_script(text, errbuf);
}

bool idaapi sql_eval_snippet(const char* str, qstring* errbuf) {
    if (errbuf != nullptr) errbuf->clear();
    return run_script(str != nullptr ? str : "", errbuf);
}

syntax_highlight_style to_ida_style(sql_highlight::Style s) {
    switch (s) {
        case sql_highlight::Style::Keyword: return HF_KEYWORD1;
        case sql_highlight::Style::String: return HF_STRING;
        case sql_highlight::Style::Comment: return HF_COMMENT;
        case sql_highlight::Style::Number: return HF_NUMBER;
        case sql_highlight::Style::QuotedIdentifier: return HF_KEYWORD3;
    }
    return HF_DEFAULT;
}

void idaapi sql_highlight_block(void* , highlighter_cbs_t* cbs, const qstring& text) {
    if (cbs == nullptr) return;
    int state = cbs->prev_block_state();
    if (state < sql_highlight::kNormal || state > sql_highlight::kBacktick) state = sql_highlight::kNormal;
    std::vector<sql_highlight::Span> spans;
    const std::string block(text.c_str(), text.length());
    const int end_state = sql_highlight::sql_highlight(block, state, spans);
    for (const auto& s : spans) {
        cbs->set_style(static_cast<int32>(s.start), static_cast<int32>(s.len), to_ida_style(s.style));
    }
    cbs->set_block_state(end_state);
}

syntax_highlighter_t g_highlighter(&sql_highlight_block);

extlang_t g_sql = {
    sizeof(extlang_t),
    0,
    0,
    "SQL",
    "sql",
    &g_highlighter,
    nullptr,
    sql_compile_file,
    nullptr,
    nullptr,
    sql_eval_snippet,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
};

std::string describe(const extlang_t* el) {
    std::string s = el->name != nullptr ? el->name : "?";
    if (el->fileext != nullptr) s += std::string(" (.") + el->fileext + ")";
    return s;
}

void free_icon() {
#if IDASQL_HAS_EXTLANG_ICON
    if (g_icon > 0) free_custom_icon(g_icon);
    g_icon = 0;
    g_sql.set_icon(0);
#endif
}

void pin_this_module() {
#ifdef _WIN32
    HMODULE self = nullptr;
    (void)GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                             reinterpret_cast<LPCWSTR>(&pin_this_module), &self);
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<void*>(&pin_this_module), &info) && info.dli_fname)
        (void)dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE);
#endif
}

}

bool install(const Host& host, std::string* why_not) {
    if (g_installed) {
        g_host = host;
        return true;
    }
    {
        const extlang_object_t by_name = find_extlang_by_name(g_sql.name);
        const extlang_object_t by_ext = find_extlang_by_ext(g_sql.fileext);
        const extlang_t* taken = by_name != nullptr ? static_cast<extlang_t*>(by_name)
                                                    : static_cast<extlang_t*>(by_ext);
        if (taken != nullptr && taken != &g_sql) {
            if (why_not != nullptr) {
                *why_not = "another script language is registered as " + describe(taken);
            }
            return false;
        }
    }
    g_host = host;
#if IDASQL_HAS_EXTLANG_ICON
    g_icon = load_custom_icon(kSqlExtlangIconPng, sizeof(kSqlExtlangIconPng), "png");
    if (g_icon > 0) g_sql.set_icon(g_icon);
    else g_icon = 0;
#endif
    if (install_extlang(&g_sql) < 0) {
        g_host = Host{};
        free_icon();
        if (why_not != nullptr) *why_not = "IDA refused to register the SQL script language";
        return false;
    }
    g_installed = true;
    return true;
}

void uninstall() {
    g_host = Host{};
    if (!g_installed) return;
    if (g_sql.refcnt > 0) {
        pin_this_module();
        msg("IDASQL: SQL script language stays registered (still referenced by IDA)\n");
        return;
    }
    remove_extlang(&g_sql);
    g_installed = false;
    free_icon();
}

bool installed() { return g_installed; }

}
}
