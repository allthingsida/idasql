// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <string>

#include <xsql/thinclient/url_host.hpp>

namespace idasql {

inline bool is_valid_auth_token(const std::string& token) {
    if (token.empty()) {
        return false;
    }
    for (const char c : token) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
        if (!ok) {
            return false;
        }
    }
    return true;
}

inline const char* invalid_auth_token_message() {
    return "Error: the token may contain only letters, digits and - . _ ~";
}

inline std::string http_connection_line(const std::string& host, int port,
                                        const std::string& token) {
    std::string line = "idasql HTTP server at http://" +
                       xsql::thinclient::format_connect_url_host(host) + ":" +
                       std::to_string(port) + " (";
    if (!token.empty()) {
        line += "token " + token + "; ";
    }
    line += "GET /help first)";
    return line;
}

inline std::string mcp_client_config(const std::string& host, int port) {
    return "{\n"
           "  \"mcpServers\": {\n"
           "    \"idasql\": {\n"
           "      \"url\": \"http://" +
           xsql::thinclient::format_connect_url_host(host) + ":" + std::to_string(port) +
           "/sse\"\n"
           "    }\n"
           "  }\n"
           "}\n";
}

}
