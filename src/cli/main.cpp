// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <idasql/platform.hpp>

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <string>
#include <cstring>
#include <cctype>
#include <vector>
#include <algorithm>
#include <csignal>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <thread>
#include <chrono>
#include <cstdint>
#include <memory>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#include <xsql/json.hpp>
#include <xsql/query_script.hpp>
#include <xsql/thinclient/server.hpp>
#include <xsql/thinclient/url_host.hpp>
#include "../common/http_server.hpp"
#include "../common/connection_text.hpp"
#include <xsql/thinclient/clipboard.hpp>
#include "../common/http_format.hpp"
#include "../common/idasql_commands.hpp"
#include "../common/pin_commands.hpp"
#include "../common/remote_commands.hpp"
#include <idasql/autostart_pin.hpp>
#include "../common/json_utils.hpp"
#include "../common/query_log.hpp"
#include "../common/sql_script.hpp"
#include "../common/binary_query.hpp"

#include "../common/idasql_version.hpp"
#include "commands.hpp"
#include "../lib/src/instances.hpp"
#include "../lib/src/ui_actions.hpp"

#ifdef IDASQL_HAS_MCP
#include "../common/mcp_server.hpp"
#endif

namespace {
    std::atomic<bool> g_quit_requested{false};
#ifdef IDASQL_HAS_MCP
    std::unique_ptr<idasql::IDAMCPServer> g_mcp_server;
#endif
    std::unique_ptr<idasql::IDAHTTPServer> g_repl_http_server;
    idasql::cli::QueryLogger g_query_logger;
}

static xsql::ScriptResult run_logged_sql_script(
    idasql::Database& db,
    std::string_view source,
    const std::string& sql,
    const xsql::ScriptOptions& options) {
    g_query_logger.log_start(source, sql);
    auto result = idasql::run_sql_script(db, sql, options);
    g_query_logger.log_finish(source, sql, result);
    return result;
}

static xsql::ScriptResult run_logged_sql_script(
    idasql::Database& db,
    std::string_view source,
    const std::string& sql) {
    g_query_logger.log_start(source, sql);
    auto result = idasql::run_sql_script(db, sql);
    g_query_logger.log_finish(source, sql, result);
    return result;
}

extern "C" void signal_handler(int sig) {
    g_quit_requested.store(true);
#ifdef _WIN32
    std::signal(sig, signal_handler);
#else
    (void)sig;
#endif
}

struct TablePrinter {
    std::vector<std::string> columns;
    std::vector<std::vector<std::string>> rows;
    std::vector<size_t> widths;
    bool first_row = true;

    void add_row(const std::vector<std::string>& cols,
                 const std::vector<std::string>& values) {
        if (first_row) {
            columns = cols;
            widths.assign(columns.size(), 0);
            for (size_t i = 0; i < columns.size(); i++) {
                widths[i] = (std::max)(widths[i], columns[i].length());
            }
            first_row = false;
        }

        std::vector<std::string> row = values;
        if (row.size() < columns.size()) {
            row.resize(columns.size());
        }
        for (size_t i = 0; i < row.size(); i++) {
            widths[i] = (std::max)(widths[i], row[i].length());
        }
        rows.push_back(std::move(row));
    }

    void print() {
        if (columns.empty()) return;

        std::string sep = "+";
        for (size_t w : widths) {
            sep += std::string(w + 2, '-') + "+";
        }

        std::cout << sep << "\n| ";
        for (size_t i = 0; i < columns.size(); i++) {
            std::cout << std::left;
            std::cout.width(widths[i]);
            std::cout << columns[i] << " | ";
        }
        std::cout << "\n" << sep << "\n";

        for (const auto& row : rows) {
            std::cout << "| ";
            for (size_t i = 0; i < row.size(); i++) {
                std::cout << std::left;
                std::cout.width(widths[i]);
                std::cout << row[i] << " | ";
            }
            std::cout << "\n";
        }
        std::cout << sep << "\n";
        std::cout << rows.size() << " row(s)\n";
    }
};

#include <idasql/platform_undef.hpp>

#ifdef _WIN32
#include <xsql/json.hpp>
#include <idasql/database.hpp>
#else
#include <idasql/database.hpp>
#include <xsql/json.hpp>
#endif
#include <idasql/idapython.hpp>
#include <idalib.hpp>
#include <kernwin.hpp>
#include <loader.hpp>

#include <auto.hpp>
#include <netnode.hpp>
#include "../lib/src/ida_compat.hpp"
#if IDASQL_HAS_DEEP_LINKS
#include "../lib/src/deep_link.hpp"
#endif

struct idapython_runtime_guard_t {
    bool acquired = false;
    ~idapython_runtime_guard_t() {
        if (acquired) {
            idasql::idapython::runtime_release();
        }
    }
};

static void print_script_statement_table(const xsql::ScriptStatementResult& stmt) {
    if (stmt.columns.empty()) return;
    TablePrinter printer;
    for (const auto& row : stmt.rows) {
        printer.add_row(stmt.columns, row);
    }
    printer.print();
}

static void print_script_result_tables(const xsql::ScriptResult& script_result) {
    if (!script_result.parse_error.empty()) {
        std::cerr << "Error: " << script_result.parse_error << "\n";
        return;
    }
    bool wrote_result = false;
    for (const auto& stmt : script_result.results) {
        if (!stmt.success) {
            if (wrote_result) std::cout << "\n";
            std::cerr << "Error in statement " << (stmt.statement_index + 1)
                      << ": " << stmt.error << "\n";
            wrote_result = true;
            continue;
        }
        if (stmt.columns.empty()) {
            for (const auto& w : stmt.warnings) std::cerr << "Warning: " << w << "\n";
            if (stmt.timed_out) std::cerr << "Warning: query timed out; results are partial\n";
            continue;
        }
        if (wrote_result) std::cout << "\n";
        print_script_statement_table(stmt);
        for (const auto& w : stmt.warnings) std::cerr << "Warning: " << w << "\n";
        if (stmt.timed_out) std::cerr << "Warning: query timed out; results are partial\n";
        wrote_result = true;
    }
}

static std::string query_result_to_json(
    idasql::Database& db, std::string_view source,
    const std::string& sql, const xsql::ScriptOptions& options);

static void run_repl(idasql::Database& db) {
    std::string line;
    std::string query;
    std::cout << "IDASQL Interactive Mode\n"
              << IDASQL_COPYRIGHT_STRING "\n"
              << "Type .help for commands, .quit to exit\n\n";

    while (true) {
        if (g_quit_requested.load()) {
            std::cout << "\nInterrupted.\n";
            break;
        }

        std::cout << (query.empty() ? "idasql> " : "   ...> ");
        std::cout.flush();

        if (!std::getline(std::cin, line)) break;
        if (line.empty()) continue;

        if (query.empty() && !line.empty() && line[0] == '.') {
            idasql::CommandCallbacks callbacks;
            callbacks.get_tables = [&db]() -> std::string {
                std::stringstream ss;
                auto result = db.query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name");
                for (const auto& row : result.rows) {
                    if (row.size() > 0) ss << row[0] << "\n";
                }
                return ss.str();
            };
            callbacks.get_schema = [&db](const std::string& table) -> std::string {
                auto result = db.query("SELECT sql FROM sqlite_master WHERE name='" + table + "'");
                if (result.success && !result.rows.empty() && result.rows[0].size() > 0) {
                    return std::string(result.rows[0][0]);
                }
                return "Table not found: " + table;
            };
            callbacks.get_info = [&db]() -> std::string {
                return db.info();
            };

#ifdef IDASQL_HAS_MCP
            callbacks.mcp_status = []() -> std::string {
                if (g_mcp_server && g_mcp_server->is_running()) {
                    return idasql::format_mcp_status(
                        g_mcp_server->port(), true, g_mcp_server->bind_addr());
                } else {
                    return "MCP server not running\nUse '.mcp start' to start\n";
                }
            };

            callbacks.mcp_start = [&db](int req_port, const std::string& bind_addr) -> std::string {
                if (g_mcp_server && g_mcp_server->is_running()) {
                    return idasql::format_mcp_status(
                        g_mcp_server->port(), true, g_mcp_server->bind_addr());
                }

                if (!g_mcp_server) {
                    g_mcp_server = std::make_unique<idasql::IDAMCPServer>();
                }

                std::string addr = bind_addr;
                idasql::autostart::apply_pin_fallback(
                    idasql::autostart::load().mcp, req_port, addr);

                idasql::QueryCallback sql_cb = [&db](const std::string& sql) -> std::string {
                    auto result = run_logged_sql_script(db, "mcp", sql);
                    return xsql::script_result_to_text(result);
                };

                g_mcp_server->set_deep_links_available(IDASQL_HAS_DEEP_LINKS != 0);
                int port = g_mcp_server->start(req_port, sql_cb, addr, true);
                if (port <= 0) {
                    return "Error: Failed to start MCP server\n";
                }
                idasql::instances::self().set_mcp(idasql::instances::mcp_url(g_mcp_server->bind_addr(), port), false);

                std::cout << idasql::format_mcp_info(port, g_mcp_server->bind_addr());
                std::cout << "Press Ctrl+C to stop MCP server and return to REPL...\n\n";
                std::cout.flush();

                (void)xsql::thinclient::try_copy_text_to_clipboard_windows(
                    idasql::mcp_client_config(g_mcp_server->bind_addr(), port));

                g_quit_requested.store(false);
                auto old_handler = std::signal(SIGINT, signal_handler);
#ifdef _WIN32
                auto old_break_handler = std::signal(SIGBREAK, signal_handler);
#endif

                g_mcp_server->set_interrupt_check([]() {
                    return g_quit_requested.load();
                });

                g_mcp_server->run_until_stopped();
                idasql::instances::self().set_mcp("", false);

                std::signal(SIGINT, old_handler);
#ifdef _WIN32
                std::signal(SIGBREAK, old_break_handler);
#endif
                g_quit_requested.store(false);

                return "MCP server stopped. Returning to REPL.\n";
            };

            callbacks.mcp_stop = []() -> std::string {
                if (g_mcp_server && g_mcp_server->is_running()) {
                    g_mcp_server->stop();
                    return "MCP server stopped\n";
                }
                return "MCP server not running\n";
            };
#endif

            callbacks.http_status = []() -> std::string {
                if (g_repl_http_server && g_repl_http_server->is_running()) {
                    return idasql::format_http_status(
                        g_repl_http_server->port(), true, g_repl_http_server->bind_addr());
                }
                return "HTTP server not running\nUse '.http start' to start\n";
            };

            callbacks.http_start = [&db](int req_port, const std::string& bind_addr,
                                         const std::string& token) -> std::string {
                if (g_repl_http_server && g_repl_http_server->is_running()) {
                    return idasql::format_http_status(
                        g_repl_http_server->port(), true, g_repl_http_server->bind_addr());
                }

                if (!g_repl_http_server) {
                    g_repl_http_server = std::make_unique<idasql::IDAHTTPServer>();
                }

                std::string addr = bind_addr;
                std::string auth_token = token;
                idasql::autostart::apply_pin_fallback(
                    idasql::autostart::load().http, req_port, addr, &auth_token);
                if (!auth_token.empty() && !idasql::is_valid_auth_token(auth_token)) {
                    return std::string(idasql::invalid_auth_token_message()) + "\n";
                }

                idasql::HTTPQueryCallback sql_cb =
                    [&db](const std::string& sql, const xsql::ScriptOptions& options) {
                        return run_logged_sql_script(
                            db, "http", sql, idasql::with_default_timeout(options));
                    };

                int port = g_repl_http_server->start(req_port, sql_cb, addr, true, auth_token);
                if (port <= 0) {
                    return "Error: Failed to start HTTP server\n";
                }
                idasql::instances::self().set_http(
                    idasql::instances::http_url(g_repl_http_server->bind_addr(), port), !auth_token.empty());

                std::cout << idasql::format_http_info(
                    port, g_repl_http_server->bind_addr(), "Press Ctrl+C to stop and return to REPL.");
                std::cout.flush();

                (void)xsql::thinclient::try_copy_text_to_clipboard_windows(
                    idasql::http_connection_line(
                        g_repl_http_server->bind_addr(), port, auth_token));

                g_quit_requested.store(false);
                auto old_handler = std::signal(SIGINT, signal_handler);
#ifdef _WIN32
                auto old_break_handler = std::signal(SIGBREAK, signal_handler);
#endif

                g_repl_http_server->set_interrupt_check([]() {
                    return g_quit_requested.load();
                });

                g_repl_http_server->run_until_stopped();
                idasql::instances::self().set_http("", false);

                std::signal(SIGINT, old_handler);
#ifdef _WIN32
                std::signal(SIGBREAK, old_break_handler);
#endif
                g_quit_requested.store(false);

                return "HTTP server stopped. Returning to REPL.\n";
            };

            callbacks.http_stop = []() -> std::string {
                if (g_repl_http_server && g_repl_http_server->is_running()) {
                    g_repl_http_server->stop();
                    return "HTTP server stopped\n";
                }
                return "HTTP server not running\n";
            };

            idasql::wire_pin_callbacks(callbacks);
            idasql::wire_remote_callbacks(callbacks, false);

            std::string output;
            auto result = idasql::handle_command(line, callbacks, output);

            switch (result) {
                case idasql::CommandResult::QUIT:
                    goto exit_repl;
                case idasql::CommandResult::HANDLED:
                    if (!output.empty()) {
                        std::cout << output;
                        if (output.back() != '\n') std::cout << "\n";
                    }
                    continue;
                case idasql::CommandResult::NOT_HANDLED:
                    break;
            }
        }

        query += line + " ";

        size_t last = line.length() - 1;
        while (last > 0 && (line[last] == ' ' || line[last] == '\t')) last--;
        if (line[last] == ';') {
            auto script_result = run_logged_sql_script(db, "repl", query);
            print_script_result_tables(script_result);
            query.clear();
        }
    }

exit_repl:
    return;
}

static std::vector<std::string> parse_table_list(const std::string& spec) {
    std::vector<std::string> tables;
    std::string current;
    for (char c : spec) {
        if (c == ',' || c == ';') {
            if (!current.empty()) {
                tables.push_back(current);
                current.clear();
            }
        } else if (c != ' ' && c != '\t') {
            current += c;
        }
    }
    if (!current.empty()) {
        tables.push_back(current);
    }
    return tables;
}

static bool export_to_sql(idasql::Database& db, const char* path,
                          const std::string& table_spec) {
    std::vector<std::string> tables;
    if (!(table_spec.empty() || table_spec == "*")) {
        tables = parse_table_list(table_spec);
    }

    std::string error;
    if (!db.export_tables(tables, path, error)) {
        std::cerr << "Error: " << error << "\n";
        return false;
    }

    std::cerr << "Export complete: " << path << "\n";
    return true;
}

static bool execute_file(idasql::Database& db, const char* path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Cannot open file: " << path << "\n";
        return false;
    }

    std::stringstream buffer;
    buffer << file.rdbuf();

    auto script_result = run_logged_sql_script(db, "file", buffer.str());
    print_script_result_tables(script_result);
    return script_result.success;
}

static std::atomic<bool> g_http_stop_requested{false};
static std::atomic<int> g_close_request{0};
static std::atomic<std::uint64_t> g_http_cancel_epoch{0};

extern "C" void http_signal_handler(int sig) {
    g_http_cancel_epoch.fetch_add(1);
    g_http_stop_requested.store(true);
#ifdef _WIN32
    std::signal(sig, http_signal_handler);
#else
    (void)sig;
#endif
}

struct HttpPendingCommand {
    std::string source = "http";
    std::string sql;
    xsql::ScriptOptions options;
    std::shared_ptr<std::atomic<std::uint64_t>> cancel_cell;
    std::string result;
    bool started = false;
    bool canceled = false;
    bool completed = false;
    std::mutex done_mutex;
    std::condition_variable done_cv;
};

static std::mutex g_http_queue_mutex;
static std::condition_variable g_http_queue_cv;
static std::deque<std::shared_ptr<HttpPendingCommand>> g_http_pending_commands;
static std::atomic<bool> g_http_running{false};

static std::shared_ptr<std::atomic<std::uint64_t>> http_arm_cancel(xsql::ScriptOptions& options) {
    auto cell = std::make_shared<std::atomic<std::uint64_t>>(g_http_cancel_epoch.load());
    options.should_cancel = [cell]() { return g_http_cancel_epoch.load() != cell->load(); };
    return cell;
}

static bool http_start_command(HttpPendingCommand& cmd) {
    std::lock_guard<std::mutex> lock(cmd.done_mutex);
    if (cmd.completed) return false;
    if (cmd.canceled) {
        cmd.completed = true;
        return false;
    }
    if (cmd.cancel_cell) cmd.cancel_cell->store(g_http_cancel_epoch.load());
    cmd.started = true;
    return true;
}

static void http_apply_request_timeout(const httplib::Request& req, xsql::ScriptOptions& options) {
    if (!req.has_header("X-XSQL-Timeout")) return;
    try {
        const long ms = std::stol(req.get_header_value("X-XSQL-Timeout"));
        if (ms >= 0) options.timeout_ms = static_cast<int>(ms);
    } catch (...) {
    }
}

static std::string http_queue_and_wait(
    const std::string& sql, const xsql::ScriptOptions& options = {},
    std::shared_ptr<std::atomic<std::uint64_t>> cancel_cell = {},
    std::string source = "http") {
    if (!g_http_running.load()) {
        return xsql::json{{"success", false}, {"error", "Server not running"}}.dump();
    }

    auto cmd = std::make_shared<HttpPendingCommand>();
    cmd->source = std::move(source);
    cmd->sql = sql;
    cmd->options = options;
    cmd->cancel_cell = std::move(cancel_cell);
    cmd->completed = false;

    {
        std::lock_guard<std::mutex> lock(g_http_queue_mutex);
        if (!g_http_running.load()) {
            return xsql::json{{"success", false}, {"error", "Server not running"}}.dump();
        }
        const size_t max_queue = idasql::runtime_settings().max_queue();
        if (max_queue > 0 && g_http_pending_commands.size() >= max_queue) {
            return xsql::json{
                {"success", false},
                {"error", "Queue full"},
                {"hint", "Raise max_queue (UPDATE runtime_settings SET value=... "
                         "WHERE key='max_queue') or reduce request concurrency"}
            }.dump();
        }
        g_http_pending_commands.push_back(cmd);
    }
    g_http_queue_cv.notify_one();

    const int timeout_ms = idasql::runtime_settings().queue_admission_timeout_ms();
    std::unique_lock<std::mutex> lock(cmd->done_mutex);
    if (timeout_ms <= 0) {
        while (!cmd->completed && g_http_running.load()) {
            cmd->done_cv.wait_for(lock, std::chrono::milliseconds(100));
        }
    } else {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (!cmd->completed && g_http_running.load()) {
            if (cmd->started) {
                cmd->done_cv.wait_for(lock, std::chrono::milliseconds(100));
                continue;
            }

            if (cmd->done_cv.wait_until(lock, deadline,
                                        [&]() { return cmd->completed || cmd->started
                                                       || !g_http_running.load(); })) {
                continue;
            }

            if (!cmd->completed && !cmd->started) {
                cmd->canceled = true;
            }
            lock.unlock();
            {
                std::lock_guard<std::mutex> qlock(g_http_queue_mutex);
                auto it = std::find(g_http_pending_commands.begin(), g_http_pending_commands.end(), cmd);
                if (it != g_http_pending_commands.end()) {
                    g_http_pending_commands.erase(it);
                }
            }

            return xsql::json{
                {"success", false},
                {"error", "Request timed out while waiting in queue"},
                {"hint", "Raise queue_admission_timeout_ms (UPDATE runtime_settings SET "
                               "value=... WHERE key='queue_admission_timeout_ms') or reduce "
                               "request concurrency"}
            }.dump();
        }
    }

    if (!cmd->completed) {
        return xsql::json{{"success", false}, {"error", "Server stopped"}}.dump();
    }
    return cmd->result;
}

static std::string query_result_to_json(
    idasql::Database& db, std::string_view source,
    const std::string& sql, const xsql::ScriptOptions& options) {
    auto result = run_logged_sql_script(db, source, sql, idasql::with_default_timeout(options));
    return xsql::script_result_to_json(result, options.include_sql);
}

static std::string build_cli_http_help_text() {
    std::ostringstream out;
    out << "IDASQL HTTP REST API\n"
        << "====================\n\n"
        << "SQL interface for IDA Pro databases via HTTP.\n\n"
        << "Endpoints:\n"
        << "  GET  /         - Server greeting\n"
        << "  GET  /help     - This documentation (for LLM discovery)\n"
        << "  POST /query    - Execute SQL query or script (body = raw SQL, "
           "response = JSON)\n"
        << "  POST /cancel   - Cooperatively cancel the in-flight query\n"
        << "  GET  /status   - Server health\n"
        << "  POST /shutdown - Stop server\n\n"
        << "Discover Schema:\n"
        << "  SELECT name, type FROM sqlite_master WHERE type IN "
           "('table','view') ORDER BY type, name;\n"
        << "  PRAGMA table_info(funcs);\n\n"
        << "Starter Queries:\n"
        << "  SELECT * FROM binary;\n"
        << "  SELECT name, addr, size FROM funcs ORDER BY size DESC LIMIT 10;\n\n"
        << "Response Format (canonical JSON):\n"
        << "  {\"success\": true, \"statement_count\": N, \"results\": "
           "[{\"columns\": [...], \"rows\": [[...]], \"row_count\": N, "
           "\"error\": null}], ...}\n"
        << "  A single statement returns a one-element results[]. Use "
           "?format=text|csv|tsv for non-JSON output.\n"
        << "  Error: {\"success\": false, \"error\": \"message\"} "
           "(request-level) or per-statement results[i].error\n\n"
        << "Authentication (if enabled):\n"
        << "  Header: Authorization: Bearer <token>\n"
        << "  Or:     X-XSQL-Token: <token>\n\n"
        << "Per-request deadline:\n"
        << "  Header: X-XSQL-Timeout: <ms> (absent or 0 = the query_timeout_ms setting)\n\n"
        << "Example:\n"
        << "  curl http://localhost:8080/help\n"
        << "  " << idasql::format_query_curl_example("http://localhost:8080") << "\n";
    return out.str();
}

static int run_http_mode(idasql::Database& db, int port, const std::string& bind_addr, const std::string& auth_token) {
    xsql::thinclient::server_config cfg;
    cfg.port = port;
    cfg.bind_address = bind_addr.empty() ? "127.0.0.1" : bind_addr;
    if (!auth_token.empty()) cfg.auth_token = auth_token;
    if (!bind_addr.empty() && bind_addr != "127.0.0.1" && bind_addr != "localhost") {
        cfg.allow_insecure_no_auth = auth_token.empty();
        std::cerr << "WARNING: Binding to non-loopback address " << bind_addr << "\n";
        if (auth_token.empty()) {
            std::cerr << "WARNING: No authentication token set. Server is accessible "
                         "without authentication.\n";
            std::cerr << "         Consider using --token <secret> for remote access.\n";
        }
    }

    cfg.setup_routes = [&auth_token, port](httplib::Server& svr) {
        svr.Get("/", [port](const httplib::Request&, httplib::Response& res) {
            const std::string base_url = "http://localhost:" + std::to_string(port);
            std::string welcome = "IDASQL HTTP Server\n\nEndpoints:\n"
                "  GET  /help     - API documentation\n"
                "  POST /query    - Execute SQL query or script\n"
                "  POST /cancel   - Cancel the in-flight query\n"
                "  GET  /status   - Health check\n"
                "  POST /shutdown - Stop server\n\n"
                "Example: " + idasql::format_query_curl_example(base_url) + "\n";
            res.set_content(welcome, "text/plain");
        });

        svr.Get("/help", [](const httplib::Request&, httplib::Response& res) {
            res.set_content(build_cli_http_help_text(), "text/plain");
        });

        svr.Post("/query", [&auth_token](const httplib::Request& req, httplib::Response& res) {
            if (!auth_token.empty()) {
                std::string token;
                if (req.has_header("X-XSQL-Token")) token = req.get_header_value("X-XSQL-Token");
                else if (req.has_header("Authorization")) {
                    auto auth = req.get_header_value("Authorization");
                    if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
                }
                if (token != auth_token) {
                    res.status = 401;
                    res.set_content(xsql::json{{"success", false}, {"error", "Unauthorized"}}.dump(), "application/json");
                    return;
                }
            }
            if (req.body.empty()) {
                res.status = 400;
                res.set_content(xsql::json{{"success", false}, {"error", "Empty query"}}.dump(), "application/json");
                return;
            }
            auto fmt_it = req.params.find("format");
            const std::string format = (fmt_it != req.params.end()) ? fmt_it->second : "json";
            if (!idasql::is_valid_query_format(format)) {
                res.status = 400;
                res.set_content(xsql::json{{"success", false},
                    {"error", "unrecognized ?format '" + format +
                         "' (expected json, text, csv, or tsv)"}}.dump(),
                    "application/json");
                return;
            }
            xsql::ScriptOptions options;
            auto cont_it = req.params.find("continue_on_error");
            if (cont_it != req.params.end() && cont_it->second == "1") {
                options.continue_on_error = true;
            }
            auto incl_it = req.params.find("include_sql");
            if (incl_it != req.params.end() && incl_it->second == "1") {
                options.include_sql = true;
            }
            http_apply_request_timeout(req, options);
            auto cancel_cell = http_arm_cancel(options);

            std::string result = http_queue_and_wait(req.body, options, cancel_cell);
            auto [body, content_type] = idasql::render_query_response(result, format);
            res.set_content(body, content_type);
        });

        svr.Post("/cancel", [&auth_token](const httplib::Request& req, httplib::Response& res) {
            if (!auth_token.empty()) {
                std::string token;
                if (req.has_header("X-XSQL-Token")) token = req.get_header_value("X-XSQL-Token");
                else if (req.has_header("Authorization")) {
                    auto auth = req.get_header_value("Authorization");
                    if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
                }
                if (token != auth_token) {
                    res.status = 401;
                    res.set_content(
                        xsql::json{{"success", false}, {"error", "Unauthorized"}}.dump(),
                        "application/json");
                    return;
                }
            }
            g_http_cancel_epoch.fetch_add(1);
            res.set_content(
                xsql::json{
                    {"success", true},
                    {"message", "Cancellation requested"}
                }.dump(),
                "application/json");
        });

        svr.Get("/status", [&auth_token](const httplib::Request& req, httplib::Response& res) {
            if (!auth_token.empty()) {
                std::string token;
                if (req.has_header("X-XSQL-Token")) token = req.get_header_value("X-XSQL-Token");
                else if (req.has_header("Authorization")) {
                    auto auth = req.get_header_value("Authorization");
                    if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
                }
                if (token != auth_token) {
                    res.status = 401;
                    res.set_content(xsql::json{{"success", false}, {"error", "Unauthorized"}}.dump(), "application/json");
                    return;
                }
            }
            std::string result = http_queue_and_wait("SELECT COUNT(*) FROM funcs", {}, {}, "http/status");
            try {
                auto j = xsql::json::parse(result);
                if (j.value("success", false) && j.contains("results")
                    && j["results"].is_array() && !j["results"].empty()) {
                    const auto& r0 = j["results"][0];
                    if (r0.contains("rows") && r0["rows"].is_array() && !r0["rows"].empty()
                        && r0["rows"][0].is_array() && !r0["rows"][0].empty()) {
                        int count = std::stoi(r0["rows"][0][0].get<std::string>());
                        res.set_content(xsql::json{{"success", true}, {"status", "ok"}, {"tool", "idasql"}, {"functions", count}}.dump(), "application/json");
                        return;
                    }
                }
            } catch (...) {}
            res.set_content(xsql::json{{"success", true}, {"status", "ok"}, {"tool", "idasql"}, {"functions", "?"}}.dump(), "application/json");
        });

        svr.Post("/shutdown", [&auth_token](const httplib::Request& req, httplib::Response& res) {
            if (!auth_token.empty()) {
                std::string token;
                if (req.has_header("X-XSQL-Token")) token = req.get_header_value("X-XSQL-Token");
                else if (req.has_header("Authorization")) {
                    auto auth = req.get_header_value("Authorization");
                    if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
                }
                if (token != auth_token) {
                    res.status = 401;
                    res.set_content(xsql::json{{"success", false}, {"error", "Unauthorized"}}.dump(), "application/json");
                    return;
                }
            }
            res.set_content(xsql::json{{"success", true}, {"message", "Shutting down"}}.dump(), "application/json");
            g_http_cancel_epoch.fetch_add(1);
            g_http_stop_requested.store(true);
            g_http_queue_cv.notify_all();
        });
    };

    xsql::thinclient::server http_server(cfg);
    g_http_running.store(true);
    g_http_stop_requested.store(false);
    g_http_cancel_epoch.store(0);

    auto old_handler = std::signal(SIGINT, http_signal_handler);
#ifdef _WIN32
    auto old_break_handler = std::signal(SIGBREAK, http_signal_handler);
#else
    auto old_term_handler = std::signal(SIGTERM, http_signal_handler);
#endif

    http_server.run_async();

    if (!http_server.is_running()) {
        std::cerr << "Error: Failed to start HTTP server on "
                  << cfg.bind_address << ":" << port
                  << " (port in use or bind refused).\n";
        g_http_running.store(false);
        std::signal(SIGINT, old_handler);
#ifdef _WIN32
        std::signal(SIGBREAK, old_break_handler);
#else
        std::signal(SIGTERM, old_term_handler);
#endif
        return 1;
    }

    int actual_port = http_server.port();
    idasql::instances::self().set_http(idasql::instances::http_url(cfg.bind_address, actual_port),
                                       !auth_token.empty());

    std::cout << "IDASQL HTTP server: http://"
              << xsql::thinclient::format_url_host(cfg.bind_address) << ":" << actual_port << "\n";
    std::cout << "Database: " << db.info() << "\n";
    std::cout << "Press Ctrl+C to stop.\n\n";
    std::cout.flush();

    while (g_http_running.load() && !g_http_stop_requested.load()) {
        std::shared_ptr<HttpPendingCommand> cmd;

        {
            std::unique_lock<std::mutex> lock(g_http_queue_mutex);
            if (g_http_queue_cv.wait_for(lock, std::chrono::milliseconds(100),
                                          []() { return !g_http_pending_commands.empty() ||
                                                        g_http_stop_requested.load(); })) {
                if (!g_http_pending_commands.empty()) {
                    cmd = g_http_pending_commands.front();
                    g_http_pending_commands.pop_front();
                }
            }
        }

        if (cmd) {
            const bool should_execute = http_start_command(*cmd);

            if (should_execute) {
                std::string result = query_result_to_json(db, cmd->source, cmd->sql, cmd->options);
                {
                    std::lock_guard<std::mutex> lock(cmd->done_mutex);
                    cmd->result = std::move(result);
                    cmd->completed = true;
                }
            }

            cmd->done_cv.notify_one();
        }
    }

    g_http_running.store(false);
    g_http_queue_cv.notify_all();

    std::deque<std::shared_ptr<HttpPendingCommand>> pending;
    {
        std::lock_guard<std::mutex> lock(g_http_queue_mutex);
        pending.swap(g_http_pending_commands);
    }
    while (!pending.empty()) {
        auto cmd = pending.front();
        pending.pop_front();
        if (!cmd) continue;
        {
            std::lock_guard<std::mutex> dlock(cmd->done_mutex);
            if (!cmd->completed) {
                cmd->result = xsql::json{{"success", false}, {"error", "Server stopped"}}.dump();
                cmd->completed = true;
            }
        }
        cmd->done_cv.notify_one();
    }

    http_server.stop();

    std::signal(SIGINT, old_handler);
#ifdef _WIN32
    std::signal(SIGBREAK, old_break_handler);
#else
    std::signal(SIGTERM, old_term_handler);
#endif
    std::cout << "\nHTTP server stopped.\n";
    std::cout.flush();
    return 0;
}

static std::string make_upgrade_json(const idasql::Database& db, const std::string& input) {
    const std::string message = "Database upgraded from 32-bit .idb to 64-bit "
                                ".i64; reopen with -s <reopen_with>.";
    return xsql::json{
        {"status", "upgraded"},
        {"input", input},
        {"reopen_with", db.upgraded_i64_path()},
        {"upgrade_log", db.upgrade_log_path()},
        {"message", message}
    }.dump();
}

static void route_ida_runtime_stdout_to_stderr() {
#ifdef _WIN32
    HMODULE ucrt = GetModuleHandleW(L"ucrtbase.dll");
    if (ucrt == nullptr) {
        return;
    }
    using dup2_fn = int(__cdecl*)(int, int);
    auto ucrt_dup2 = reinterpret_cast<dup2_fn>(GetProcAddress(ucrt, "_dup2"));
    if (ucrt_dup2 == nullptr) {
        return;
    }
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == nullptr || out == INVALID_HANDLE_VALUE) {
        return;
    }
    SetHandleInformation(out, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    (void)ucrt_dup2(2, 1);
    SetHandleInformation(out, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    SetStdHandle(STD_OUTPUT_HANDLE, out);
#endif
}

static idasql::cli::BuildInfo cli_build_info() {
    idasql::cli::BuildInfo b;
    b.ida_sdk_version = IDA_SDK_VERSION;
    b.deep_links = IDASQL_HAS_DEEP_LINKS != 0;
    return b;
}

static void print_usage() {
    std::cerr << "idasql v" IDASQL_VERSION_STRING " - SQL interface to IDA databases\n"
              << IDASQL_COPYRIGHT_STRING "\n\n"
              << "Usage: idasql -s <file> [-q <query>] [-f <file>] [-i] [--export "
                 "<file>]\n\n"
              << "Options:\n"
              << "  -s <file>            IDA database (.idb/.i64) OR raw binary "
                 "(.exe/.dll/firmware/etc.)\n"
              << "                       - raw binaries trigger fresh idalib analysis "
                 "and string-list rebuild\n"
              << "                       - legacy 32-bit .idb files upgrade to .i64 "
                 "and require an explicit reopen\n"
              << "  --token <token>      Auth token for HTTP server mode: letters, "
                 "digits, - . _ ~ (MCP has no auth)\n"
              << "  -q <sql>             Execute SQL query or semicolon-separated "
                 "script\n"
              << "  -f <file>            Execute SQL from file\n"
              << "  -i                   Interactive REPL mode\n"
              << "  -w, --write          Save database on exit (persist changes)\n"
              << "  --export <file>      Export tables to SQL file (local mode only)\n"
              << "  --export-tables=X    Tables to export: * (all, default) or "
                 "table1,table2,...\n"
              << "  --http [port]        Start HTTP REST server (default: 8080, local "
                 "mode only)\n"
              << "  --bind <addr>        Bind address for HTTP/MCP server (default: "
                 "127.0.0.1)\n"
              << "  -v, --verbose        Log all SQL query requests to stdout\n"
              << "  --log-file <file>    Append human-readable SQL query logs to <file>\n"
              << "  --json-logfile <f>   Append JSONL SQL query logs to <f>\n"
#ifdef IDASQL_HAS_MCP
              << "  --mcp [port]         Start MCP server (default: random port, use "
                 "in -i mode)\n"
              << "                       Or use .mcp start in interactive mode\n"
#endif
              << "  -h, --help           Show this help\n"
              << "  --version            Show version\n"
              << "\n";
    idasql::cli::print_command_list(idasql::cli::build_command_table(cli_build_info()), std::cerr);
    std::cerr << "\n"
              << "Examples:\n"
              << "  idasql -s test.i64 -q \"SELECT name, size FROM funcs LIMIT 10\"\n"
              << "  idasql -s test.i64 -f queries.sql\n"
              << "  idasql -s test.i64 -i\n"
              << "  idasql -s test.i64 --export dump.sql\n"
              << "  idasql -s test.i64 --http 8080\n"
              << "  idasql -s sample.exe --http            # raw PE: idalib "
                 "auto-analyzes, then serves SQL (default port 8080)\n"
              << "  idasql -s firmware.bin -q \"SELECT * FROM binary\"\n"
#ifdef IDASQL_HAS_MCP
              << "  idasql -s test.i64 --mcp 9000\n";
#else
              ;
#endif
}

int main(int argc, char* argv[]) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif

    {
        const auto table = idasql::cli::build_command_table(cli_build_info());
        int rc = 0;
        if (idasql::cli::dispatch(table, std::vector<std::string>(argv + 1, argv + argc), rc, std::cout, std::cerr))
            return rc;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage();
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0) {
            std::cout << "idasql v" IDASQL_VERSION_STRING "\n" IDASQL_COPYRIGHT_STRING "\n";
            return 0;
        }
    }

    std::string db_path;
    std::string query;
    std::string sql_file;
    std::string export_file;
    std::string export_tables = "*";
    std::string auth_token;
    std::string bind_addr;
    bool verbose = false;
    std::string log_file;
    std::string json_log_file;
    bool interactive = false;
    bool write_mode = false;
    bool http_mode = false;
    int http_port = 8080;
    bool mcp_mode = false;
    int mcp_port = 0;

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "-s") == 0) && i + 1 < argc) {
            db_path = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            auth_token = argv[++i];
        } else if (strcmp(argv[i], "-q") == 0 && i + 1 < argc) {
            query = argv[++i];
        } else if ((strcmp(argv[i], "-f") == 0) && i + 1 < argc) {
            sql_file = argv[++i];
        } else if (strcmp(argv[i], "-i") == 0) {
            interactive = true;
        } else if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--write") == 0) {
            write_mode = true;
        } else if (strcmp(argv[i], "--export") == 0 && i + 1 < argc) {
            export_file = argv[++i];
        } else if (strncmp(argv[i], "--export-tables=", 16) == 0) {
            export_tables = argv[i] + 16;
        } else if (strcmp(argv[i], "--http") == 0) {
            http_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                if (!idasql::parse_port(argv[++i], http_port)) {
                    std::cerr << "Error: invalid --http port '" << argv[i]
                              << "' (expected a number 0-65535)\n";
                    return 1;
                }
            }
#ifdef IDASQL_HAS_MCP
        } else if (strcmp(argv[i], "--mcp") == 0) {
            mcp_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                if (!idasql::parse_port(argv[++i], mcp_port)) {
                    std::cerr << "Error: invalid --mcp port '" << argv[i]
                              << "' (expected a number 0-65535)\n";
                    return 1;
                }
            }
#else
        } else if (strcmp(argv[i], "--mcp") == 0) {
            std::cerr << "Error: MCP mode not available. Rebuild with "
                         "-DIDASQL_WITH_MCP=ON\n";
            return 1;
#endif
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(argv[i], "--log-file") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                std::cerr << "Error: --log-file requires a file path\n";
                return 1;
            }
            log_file = argv[++i];
        } else if (strncmp(argv[i], "--log-file=", 11) == 0) {
            log_file = argv[i] + 11;
            if (log_file.empty()) {
                std::cerr << "Error: --log-file requires a file path\n";
                return 1;
            }
        } else if (strcmp(argv[i], "--json-logfile") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                std::cerr << "Error: --json-logfile requires a file path\n";
                return 1;
            }
            json_log_file = argv[++i];
        } else if (strncmp(argv[i], "--json-logfile=", 15) == 0) {
            json_log_file = argv[i] + 15;
            if (json_log_file.empty()) {
                std::cerr << "Error: --json-logfile requires a file path\n";
                return 1;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            continue;
        } else {
            std::cerr << "Unknown option: " << argv[i] << "\n";
            print_usage();
            return 1;
        }
    }

    if (!auth_token.empty() && !idasql::is_valid_auth_token(auth_token)) {
        std::cerr << idasql::invalid_auth_token_message() << "\n";
        return 1;
    }
    if (db_path.empty()) {
        std::cerr << "Error: Database path required (-s)\n\n";
        print_usage();
        return 1;
    }

    bool has_action = !query.empty() || !sql_file.empty() || interactive || !export_file.empty() || http_mode || mcp_mode;
    if (!has_action) {
        std::cerr << "Error: Specify -q, -f, -i, --export, --http";
#ifdef IDASQL_HAS_MCP
        std::cerr << ", or --mcp";
#endif
        std::cerr << "\n\n";
        print_usage();
        return 1;
    }

    if (verbose || !log_file.empty() || !json_log_file.empty()) {
        std::string log_err;
        if (!g_query_logger.configure(verbose, log_file, json_log_file, log_err)) {
            std::cerr << "Error: " << log_err << "\n";
            return 1;
        }
    }

    route_ida_runtime_stdout_to_stderr();
    int init_rc = init_library();
    if (init_rc != 0) {
        std::cerr << "Error: Failed to initialize IDA library: " << init_rc << std::endl;
        return 1;
    }

    batch = 1;

    qsetenv("IDASQL_ALLOW_LEGACY_IDB_UPGRADE_IN_PROCESS", "1");

    std::cerr << "Opening: " << db_path << "..." << std::endl;
    idasql::Database db;
    if (!db.open(db_path.c_str())) {
        if (db.open_outcome() == idasql::OpenOutcome::UpgradedReopenRequired) {
            std::cout << make_upgrade_json(db, db_path) << std::endl;
            std::cerr << "Database was upgraded to 64-bit. Reopen with: -s "
                      << db.upgraded_i64_path() << std::endl;
            return 3;
        }
        std::cerr << "Error: " << db.error() << std::endl;
        return 1;
    }
    if (!db.open_notice().empty()) {
        std::cerr << db.open_notice() << std::endl;
    }
    std::cerr << "Database opened successfully." << std::endl;

    idapython_runtime_guard_t idapython_runtime;
    std::string idapython_runtime_error;
    idapython_runtime.acquired = idasql::idapython::runtime_acquire(&idapython_runtime_error);
    if (!idapython_runtime.acquired) {
        std::cerr << "Warning: IDAPython capture runtime init failed: "
                  << idapython_runtime_error << std::endl;
    }

    auto save_if_requested = [&]() {
        const int close = g_close_request.load();
        if (close == 2) {
            std::cerr << "Closed without saving.\n";
            std::cerr.flush();
            return;
        }
        if (!write_mode && close != 1)
            return;
        auto prev_int = std::signal(SIGINT, SIG_IGN);
#ifdef _WIN32
        auto prev_brk = std::signal(SIGBREAK, SIG_IGN);
#else
        auto prev_term = std::signal(SIGTERM, SIG_IGN);
#endif
        const bool saved = save_database();
        std::signal(SIGINT, prev_int);
#ifdef _WIN32
        std::signal(SIGBREAK, prev_brk);
#else
        std::signal(SIGTERM, prev_term);
#endif
        if (saved) {
            std::cerr << "Database saved.\n";
        } else {
            std::cerr << "Warning: Failed to save database.\n";
        }
        std::cerr.flush();
    };

    if (http_mode) {
        idasql::ui_actions::set_quit_handler([](bool save, std::string&) {
            g_close_request.store(save ? 1 : 2);
            g_http_stop_requested.store(true);
            g_http_queue_cv.notify_all();
            return true;
        });
        int http_result = run_http_mode(db, http_port, bind_addr, auth_token);
        idasql::ui_actions::set_quit_handler(nullptr);
        save_if_requested();
        g_query_logger.close();
        std::cout.flush();
        std::cerr.flush();
        db.close();
        return http_result;
    }

#ifdef IDASQL_HAS_MCP
    if (mcp_mode) {
        idasql::QueryCallback sql_cb = [&db](const std::string& sql) -> std::string {
            auto result = run_logged_sql_script(db, "mcp", sql);
            return xsql::script_result_to_text(result);
        };

        idasql::IDAMCPServer mcp_server;
        mcp_server.set_deep_links_available(IDASQL_HAS_DEEP_LINKS != 0);
        int port = mcp_server.start(mcp_port, sql_cb,
                                    bind_addr.empty() ? "127.0.0.1" : bind_addr, true);
        if (port <= 0) {
            std::cerr << "Error: Failed to start MCP server\n";
            db.close();
            return 1;
        }

        idasql::instances::self().set_mcp(idasql::instances::mcp_url(mcp_server.bind_addr(), port), false);
        std::cout << idasql::format_mcp_info(port, mcp_server.bind_addr());
        std::cout << "Press Ctrl+C to stop...\n\n";
        std::cout.flush();

        g_quit_requested.store(false);
        std::signal(SIGINT, signal_handler);
#ifdef _WIN32
        std::signal(SIGBREAK, signal_handler);
#endif

        mcp_server.set_interrupt_check([]() {
            return g_quit_requested.load();
        });
        idasql::ui_actions::set_quit_handler([](bool save, std::string&) {
            g_close_request.store(save ? 1 : 2);
            g_quit_requested.store(true);
            return true;
        });

        mcp_server.run_until_stopped();
        idasql::ui_actions::set_quit_handler(nullptr);

        std::signal(SIGINT, SIG_DFL);
        std::cout << "\nMCP server stopped.\n";
        std::cout.flush();
        save_if_requested();
        g_query_logger.close();
        std::cout.flush();
        std::cerr.flush();
        db.close();
        return 0;
    }
#else
    if (mcp_mode) {
        std::cerr << "Error: MCP mode not available. Rebuild with -DIDASQL_WITH_MCP=ON\n";
        db.close();
        return 1;
    }
#endif

    int result = 0;

    if (!export_file.empty()) {
        if (!export_to_sql(db, export_file.c_str(), export_tables)) {
            result = 1;
        }
    } else if (!query.empty()) {
        auto query_result = run_logged_sql_script(db, "cli", query);
        print_script_result_tables(query_result);
        if (!query_result.success) {
            result = 1;
        }
    } else if (!sql_file.empty()) {
        if (!execute_file(db, sql_file.c_str())) {
            result = 1;
        }
    } else if (interactive) {
        run_repl(db);
    }

    save_if_requested();
    g_query_logger.close();

    std::cout.flush();
    std::cerr.flush();
    db.close();
    return result;
}
