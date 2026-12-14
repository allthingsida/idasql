// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <xsql/json.hpp>
#include <xsql/query_script.hpp>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>

namespace idasql {
namespace cli {

namespace query_log_detail {

inline std::filesystem::path utf8_to_fs_path(const std::string& utf8) {
#ifdef _WIN32
    std::wstring wide;
    wide.reserve(utf8.size());
    for (std::size_t i = 0; i < utf8.size();) {
        const unsigned char b0 = static_cast<unsigned char>(utf8[i]);
        uint32_t cp = 0xFFFD;
        if (b0 < 0x80) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0) == 0xC0 && i + 1 < utf8.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(utf8[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < utf8.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<unsigned char>(utf8[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(utf8[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < utf8.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<unsigned char>(utf8[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(utf8[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(utf8[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            i += 1;
        }
        if (cp <= 0xFFFF) {
            wide.push_back(static_cast<wchar_t>(cp));
        } else {
            cp -= 0x10000;
            wide.push_back(static_cast<wchar_t>(0xD800u | (cp >> 10)));
            wide.push_back(static_cast<wchar_t>(0xDC00u | (cp & 0x3FFu)));
        }
    }
    return std::filesystem::path(wide);
#else
    return std::filesystem::path(utf8);
#endif
}

inline std::string format_timestamp(char date_time_sep) {
    const auto now = std::chrono::system_clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now.time_since_epoch()) %
                    1000;
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#ifdef _WIN32
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    char out[40];
    std::snprintf(out, sizeof(out), "%04d-%02d-%02d%c%02d:%02d:%02d.%03d",
                  tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                  date_time_sep, tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
                  static_cast<int>(ms.count() < 0 ? 0 : ms.count()));
    return std::string(out);
}

inline std::string format_elapsed_ms(double ms) {
    if (!std::isfinite(ms) || ms < 0.0) return "0ms";
    char buf[32];
    if (std::fabs(ms - std::round(ms)) < 0.05) {
        std::snprintf(buf, sizeof(buf), "%.0fms", std::round(ms));
    } else {
        std::snprintf(buf, sizeof(buf), "%.1fms", ms);
    }
    return std::string(buf);
}

inline std::string trim_trailing_newlines(std::string_view sql) {
    while (!sql.empty() && (sql.back() == '\n' || sql.back() == '\r')) {
        sql.remove_suffix(1);
    }
    return std::string(sql);
}

inline std::string extract_error(const xsql::ScriptResult& result) {
    if (!result.parse_error.empty()) return result.parse_error;
    if (result.first_error_index && *result.first_error_index < result.results.size()) {
        const auto& err = result.results[*result.first_error_index].error;
        if (!err.empty()) return err;
    }
    for (const auto& stmt : result.results) {
        if (!stmt.success && !stmt.error.empty()) return stmt.error;
    }
    return {};
}

}

class QueryLogger {
public:
    bool configure(bool verbose_stdout,
                   const std::string& text_log_path,
                   const std::string& json_log_path,
                   std::string& error,
                   std::ostream* stdout_stream = &std::cout) {
        std::lock_guard<std::mutex> lock(mutex_);
        reset_locked();

        verbose_stdout_ = verbose_stdout;
        stdout_stream_ = stdout_stream ? stdout_stream : &std::cout;

        if (!text_log_path.empty()) {
            text_file_.open(query_log_detail::utf8_to_fs_path(text_log_path),
                            std::ios::out | std::ios::app | std::ios::binary);
            if (!text_file_.is_open()) {
                error = "cannot open --log-file '" + text_log_path + "' for writing";
                reset_locked();
                return false;
            }
        }

        if (!json_log_path.empty()) {
            json_file_.open(query_log_detail::utf8_to_fs_path(json_log_path),
                            std::ios::out | std::ios::app | std::ios::binary);
            if (!json_file_.is_open()) {
                error = "cannot open --json-logfile '" + json_log_path + "' for writing";
                reset_locked();
                return false;
            }
        }

        return true;
    }

    bool enabled() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return verbose_stdout_ || text_file_.is_open() || json_file_.is_open();
    }

    void log_start(std::string_view source, std::string_view sql) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!verbose_stdout_ && !text_file_.is_open()) return;

        const std::string ts = query_log_detail::format_timestamp(' ');
        const std::string trimmed = query_log_detail::trim_trailing_newlines(sql);
        std::string line;
        line.reserve(ts.size() + source.size() + trimmed.size() + 16);
        line += '[';
        line += ts;
        line += "] [";
        line.append(source.data(), source.size());
        line += "] >> ";
        if (trimmed.find('\n') != std::string::npos) {
            line += '\n';
            std::size_t pos = 0;
            while (pos < trimmed.size()) {
                const std::size_t nl = trimmed.find('\n', pos);
                const std::size_t end = (nl == std::string::npos) ? trimmed.size() : nl;
                line += "    ";
                line.append(trimmed, pos, end - pos);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                line += '\n';
                if (nl == std::string::npos) break;
                pos = nl + 1;
            }
        } else {
            line += trimmed;
            line += '\n';
        }
        write_human_locked(line);
    }

    void log_finish(std::string_view source,
                    std::string_view sql,
                    const xsql::ScriptResult& result) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!verbose_stdout_ && !text_file_.is_open() && !json_file_.is_open()) return;

        bool any_timed_out = false;
        bool any_partial = false;
        for (const auto& stmt : result.results) {
            any_timed_out = any_timed_out || stmt.timed_out;
            any_partial = any_partial || stmt.partial;
        }
        const std::string err = query_log_detail::extract_error(result);

        if (verbose_stdout_ || text_file_.is_open()) {
            const std::string ts = query_log_detail::format_timestamp(' ');
            const std::string elapsed = query_log_detail::format_elapsed_ms(result.elapsed_ms_total);
            std::string line = "[" + ts + "] [" + std::string(source) + "] << ";
            if (result.success) {
                line += "OK (";
                line += std::to_string(result.row_count_total);
                line += (result.row_count_total == 1) ? " row, " : " rows, ";
                line += elapsed;
                if (any_timed_out) line += ", timed_out";
                if (any_partial) line += ", partial";
                line += ")\n";
            } else {
                line += "ERR (";
                line += elapsed;
                if (any_timed_out) line += ", timed_out";
                if (any_partial) line += ", partial";
                line += ")";
                if (!err.empty()) {
                    line += ": ";
                    line += err;
                }
                line += '\n';
            }
            write_human_locked(line);
        }

        if (json_file_.is_open()) {
            xsql::json record = {
                {"ts", query_log_detail::format_timestamp('T')},
                {"source", std::string(source)},
                {"sql", std::string(sql)},
                {"ok", result.success},
                {"statement_count", result.statement_count},
                {"rows", result.row_count_total},
                {"elapsed_ms", std::isfinite(result.elapsed_ms_total) ? result.elapsed_ms_total : 0.0},
                {"timed_out", any_timed_out},
                {"partial", any_partial},
                {"error", err.empty() ? xsql::json(nullptr) : xsql::json(err)},
            };
            json_file_ << record.dump() << '\n';
            json_file_.flush();
        }
    }

    void close() {
        std::lock_guard<std::mutex> lock(mutex_);
        reset_locked();
    }

private:
    void write_human_locked(const std::string& text) {
        if (verbose_stdout_ && stdout_stream_) {
            (*stdout_stream_) << text;
            stdout_stream_->flush();
        }
        if (text_file_.is_open()) {
            text_file_ << text;
            text_file_.flush();
        }
    }

    void reset_locked() {
        verbose_stdout_ = false;
        if (text_file_.is_open()) {
            text_file_.flush();
            text_file_.close();
        }
        if (json_file_.is_open()) {
            json_file_.flush();
            json_file_.close();
        }
    }

    mutable std::mutex mutex_;
    bool verbose_stdout_ = false;
    std::ostream* stdout_stream_ = &std::cout;
    std::ofstream text_file_;
    std::ofstream json_file_;
};

}
}
