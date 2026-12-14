// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include "core_common.hpp"

namespace idasql::type_facts {

struct TypeFacts {
    std::string kind = "unknown";
    std::string resolved;
    std::optional<int64_t> size;
    std::optional<int> signedness;
    int ptr_depth = 0;
    std::optional<std::string> qualifiers;
    std::optional<std::string> pointee;
    std::optional<std::string> pointee_kind;
};

enum class TypeFactColumn {
    kind = 0, qualifiers, resolved, size, signedness, ptr_depth, pointee, pointee_kind
};

TypeFacts describe_type(const tinfo_t& type);
void emit_type_fact(xsql::FunctionContext& ctx, const TypeFacts& facts, int index);

template<class Builder, class Getter>
Builder& append_type_facts_columns(Builder& builder, const std::string& prefix,
                                  Getter getter, bool include_kind = true,
                                  bool include_size = true) {
    static constexpr const char* names[] = {
        "kind", "qualifiers", "resolved", "size", "signed", "ptr_depth", "pointee", "pointee_kind"
    };
    for (int index = 0; index < 8; ++index) {
        if ((index == 0 && !include_kind) || (index == 3 && !include_size))
            continue;
        const auto type = index == 3 || index == 4 || index == 5
            ? xsql::ColumnType::Integer : xsql::ColumnType::Text;
        builder.column((prefix + names[index]).c_str(), type,
            [getter, index](xsql::FunctionContext& ctx, const auto& row) {
                emit_type_fact(ctx, getter(row), index);
            });
    }
    return builder;
}

}
