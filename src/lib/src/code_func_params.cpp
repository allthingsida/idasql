// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "code_func_params.hpp"
#include "function_rowid.hpp"

using namespace idasql::core;

namespace idasql::code {
namespace {

bool interrupted() {
    if (!xsql::vtab_interrupted()) return false;
    xsql::set_vtab_error("query interrupted: timeout while building func_params");
    return true;
}

void append_func_param_rows(ea_t owner, std::vector<FuncParamRow>& rows) {
    if (interrupted() || !idasql_is_func_start(owner)) return;
    tinfo_t type;
    func_type_data_t data;
    if (!get_tinfo(&type, owner) || !type.is_func() || !type.get_func_details(&data)) return;
    for (size_t index = 0; index < data.size(); ++index) {
        if ((index & 63u) == 0 && interrupted()) return;
        const auto& arg = data[index];
        qstring text;
        if (!arg.type.empty()) arg.type.print(&text);
        FuncParamRow row;
        row.func_addr = owner;
        row.param_index = index;
        row.param_name = arg.name.c_str();
        row.param_type = text.c_str();
        row.facts = type_facts::describe_type(arg.type);
        rows.push_back(std::move(row));
    }
}

int64_t param_rowid(const FuncParamRow& row) {
    return idasql::detail::pack_function_rowid(row.func_addr, row.param_index);
}

void param_column(xsql::FunctionContext& ctx, const FuncParamRow& row, int col) {
    switch (col) {
    case 0: ctx.result_int64(static_cast<int64_t>(row.func_addr)); break;
    case 1: ctx.result_int64(static_cast<int64_t>(row.param_index)); break;
    case 2: ctx.result_text(row.param_name); break;
    case 3: ctx.result_text(row.param_type); break;
    default: type_facts::emit_type_fact(ctx, row.facts, col - 4); break;
    }
}

}

FuncParamsInFuncIterator::FuncParamsInFuncIterator(ea_t func_addr) {
    append_func_param_rows(func_addr, rows_);
}

bool FuncParamsInFuncIterator::next() {
    if (interrupted()) {
        index_ = rows_.size();
        started_ = true;
        return false;
    }
    if (started_ && index_ < rows_.size()) ++index_;
    started_ = true;
    return index_ < rows_.size();
}

bool FuncParamsInFuncIterator::eof() const {
    return started_ && index_ >= rows_.size();
}

void FuncParamsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (!started_ || index_ >= rows_.size()) ctx.result_null();
    else param_column(ctx, rows_[index_], col);
}

int64_t FuncParamsInFuncIterator::rowid() const {
    return started_ && index_ < rows_.size() ? param_rowid(rows_[index_]) : 0;
}

CachedTableDef<FuncParamRow> define_func_params() {
    auto builder = cached_table<FuncParamRow>("func_params");
    builder.no_shared_cache()
        .estimate_rows([]() -> size_t { return get_func_qty() * 3; })
        .cache_builder([](std::vector<FuncParamRow>& rows) {
            const size_t count = get_func_qty();
            for (size_t index = 0; index < count; ++index) {
                if (interrupted()) return;
                const ea_t owner = idasql_func_ea_by_num(index);
                if (owner != BADADDR) append_func_param_rows(owner, rows);
            }
        })
        .rowid(param_rowid)
        .column_int64("func_addr", [](const FuncParamRow& row) -> int64_t {
            return static_cast<int64_t>(row.func_addr);
        })
        .column_int64("param_index", [](const FuncParamRow& row) -> int64_t {
            return static_cast<int64_t>(row.param_index);
        })
        .column_text("param_name", [](const FuncParamRow& row) { return row.param_name; })
        .column_text("param_type", [](const FuncParamRow& row) { return row.param_type; });
    type_facts::append_type_facts_columns(builder, "param_", [](const FuncParamRow& row) -> const type_facts::TypeFacts& {
        return row.facts;
    });
    builder.filter_eq("func_addr", [](int64_t owner) -> std::unique_ptr<xsql::RowIterator> {
        return std::make_unique<FuncParamsInFuncIterator>(static_cast<ea_t>(owner));
    }, 3.0, 3.0);
    return builder.build();
}

}
