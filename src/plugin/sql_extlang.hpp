// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <functional>
#include <string>

namespace idasql {

class QueryEngine;

namespace sql_extlang {

struct Host {
    QueryEngine* engine = nullptr;
    std::function<bool()> is_closing;
};

bool install(const Host& host, std::string* why_not);

void uninstall();

bool installed();

}
}
