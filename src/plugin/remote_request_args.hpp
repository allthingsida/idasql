// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.
#pragma once

#include <cstdint>
#include <string>

#include <xsql/json.hpp>

#include "../lib/src/control_channel.hpp"

namespace idasql {
namespace remote_args {

inline int64_t get_int64(const xsql::json& obj, const char* key, int64_t fallback) {
    if (!obj.is_object()) return fallback;
    const auto it = obj.find(key);
    if (it == obj.end() || !it->is_number_integer()) return fallback;
    return it->get<int64_t>();
}

inline uint64_t get_uint64(const xsql::json& obj, const char* key, uint64_t fallback) {
    if (!obj.is_object()) return fallback;
    const auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_number_unsigned()) return it->get<uint64_t>();
    if (it->is_number_integer()) {
        const int64_t v = it->get<int64_t>();
        return v >= 0 ? static_cast<uint64_t>(v) : fallback;
    }
    return fallback;
}

inline bool get_bool(const xsql::json& obj, const char* key, bool fallback) {
    if (!obj.is_object()) return fallback;
    const auto it = obj.find(key);
    if (it == obj.end() || !it->is_boolean()) return fallback;
    return it->get<bool>();
}

inline std::string get_string(const xsql::json& obj, const char* key, const std::string& fallback) {
    if (!obj.is_object()) return fallback;
    const auto it = obj.find(key);
    if (it == obj.end() || !it->is_string()) return fallback;
    return it->get<std::string>();
}

inline std::string format_asker(const control::Request& req) {
    const xsql::json empty = xsql::json::object();
    const xsql::json* from = &empty;
    if (req.args.is_object()) {
        const auto it = req.args.find("from");
        if (it != req.args.end() && it->is_object()) from = &(*it);
    }
    return get_string(*from, "exe", "a process") + " (pid "
           + std::to_string(get_uint64(*from, "pid", 0)) + ")";
}

inline std::string format_action_text(const control::Request& req) {
    if (req.action == "remote")
        return std::string("turn remote control ") + (get_bool(req.args, "on", false) ? "on" : "off");
    const std::string service = get_string(req.args, "service", "http");
    return req.action + " the " + (service == "mcp" ? "MCP" : "HTTP") + " server";
}

inline std::string validate_remote_on(const xsql::json& args, bool& out_on) {
    if (args.is_object()) {
        const auto it = args.find("on");
        if (it != args.end() && !it->is_boolean())
            return "invalid 'on' argument (expected boolean)";
    }
    out_on = get_bool(args, "on", false);
    return {};
}

inline std::string validate_service(const xsql::json& args, std::string& out_service) {
    if (args.is_object()) {
        const auto it = args.find("service");
        if (it != args.end() && !it->is_string())
            return "invalid 'service' argument (expected string)";
    }
    out_service = get_string(args, "service", "http");
    return {};
}

}
}
