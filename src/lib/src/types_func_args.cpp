// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "types_func_args.hpp"

namespace idasql {
namespace types {

const char* get_calling_convention_name(cm_t cc) {
    switch (cc & CM_CC_MASK) {
        case CM_CC_CDECL: return "cdecl";
        case CM_CC_STDCALL: return "stdcall";
        case CM_CC_FASTCALL: return "fastcall";
        case CM_CC_THISCALL: return "thiscall";
        case CM_CC_PASCAL: return "pascal";
        case CM_CC_ELLIPSIS: return "ellipsis";
        case CM_CC_SPECIAL: return "usercall";
        case CM_CC_SPECIALE: return "usercall_ellipsis";
        case CM_CC_SPECIALP: return "usercall_purged";
        case CM_CC_VOIDARG: return "voidarg";
        case CM_CC_UNKNOWN: return "unknown";
        case CM_CC_INVALID: return "invalid";
        default: return "other";
    }
}

namespace {

bool interrupted() {
    if (!xsql::vtab_interrupted()) return false;
    xsql::set_vtab_error("query interrupted: timeout while building types_func_args");
    return true;
}

FuncArgEntry argument_row(uint32_t ord, const std::string& name,
                          const func_type_data_t& fi, int index) {
    FuncArgEntry row{};
    row.type_ordinal = ord;
    row.type_name = name;
    row.arg_index = index;
    const tinfo_t& t = index == -1 ? fi.rettype : fi[index].type;
    row.arg_name = index == -1 ? "(return)" : fi[index].name.c_str();
    qstring text;
    t.print(&text);
    row.arg_type = text.c_str();
    if (index == -1) row.calling_conv = get_calling_convention_name(fi.get_cc());
    row.facts = type_facts::describe_type(t);
    return row;
}

void argument_column(xsql::FunctionContext& ctx, const FuncArgEntry& row, int col) {
    switch (col) {
        case 0: ctx.result_int(row.type_ordinal); break;
        case 1: ctx.result_text(row.type_name.c_str()); break;
        case 2: ctx.result_int(row.arg_index); break;
        case 3: ctx.result_text(row.arg_name.c_str()); break;
        case 4: ctx.result_text(row.arg_type.c_str()); break;
        case 5: ctx.result_text(row.calling_conv.c_str()); break;
        default: type_facts::emit_type_fact(ctx, row.facts, col - 6); break;
    }
}

}

void collect_func_args(std::vector<FuncArgEntry>& rows) {
    rows.clear();
    til_t* ti = get_idati();
    if (!ti) return;
    const uint32_t limit = get_ordinal_limit(ti);
    if (limit == uint32_t(-1)) return;
    for (uint32_t ord = 1; ord < limit; ++ord) {
        if (interrupted()) return;
        const char* name = get_numbered_type_name(ti, ord);
        if (!name) continue;
        tinfo_t tif;
        func_type_data_t fi;
        if (!tif.get_numbered_type(ti, ord) || !tif.is_func() || !tif.get_func_details(&fi)) continue;
        rows.push_back(argument_row(ord, name, fi, -1));
        for (size_t i = 0; i < fi.size(); ++i)
            rows.push_back(argument_row(ord, name, fi, static_cast<int>(i)));
    }
}

FuncArgsInTypeIterator::FuncArgsInTypeIterator(uint32_t ordinal) : type_ordinal_(ordinal) {
    til_t* ti = get_idati();
    if (!ti) return;
    const char* name = get_numbered_type_name(ti, ordinal);
    if (!name) return;
    type_name_ = name;
    tinfo_t tif;
    has_data_ = tif.get_numbered_type(ti, ordinal) && tif.is_func() && tif.get_func_details(&fi_);
}

bool FuncArgsInTypeIterator::next() {
    if (!has_data_ || interrupted()) { has_data_ = false; valid_ = false; return false; }
    ++idx_;
    valid_ = idx_ == -1 || (idx_ >= 0 && static_cast<size_t>(idx_) < fi_.size());
    if (valid_) current_ = argument_row(type_ordinal_, type_name_, fi_, idx_);
    return valid_;
}

bool FuncArgsInTypeIterator::eof() const { return !has_data_ || (idx_ >= -1 && !valid_); }

void FuncArgsInTypeIterator::column(xsql::FunctionContext& ctx, int col) {
    if (!valid_) ctx.result_null();
    else argument_column(ctx, current_, col);
}

int64_t FuncArgsInTypeIterator::rowid() const {
    return pack_type_rowid(type_ordinal_, idx_ + 1);
}

CachedTableDef<FuncArgEntry> define_types_func_args() {
    auto builder = cached_table<FuncArgEntry>("types_func_args")
        .no_shared_cache()
        .estimate_rows([]() -> size_t {
            til_t* ti = get_idati();
            return ti ? static_cast<size_t>(get_ordinal_limit(ti)) * 4 : 0;
        })
        .cache_builder([](std::vector<FuncArgEntry>& rows) { collect_func_args(rows); })
        .rowid([](const FuncArgEntry& row) -> int64_t {
            return pack_type_rowid(row.type_ordinal, row.arg_index + 1);
        })
        .column_int("type_ordinal", [](const FuncArgEntry& r) { return static_cast<int>(r.type_ordinal); })
        .column_text("type_name", [](const FuncArgEntry& r) { return r.type_name; })
        .column_int("arg_index", [](const FuncArgEntry& r) { return r.arg_index; })
        .column_text("arg_name", [](const FuncArgEntry& r) { return r.arg_name; })
        .column_text("arg_type", [](const FuncArgEntry& r) { return r.arg_type; })
        .column_text("calling_conv", [](const FuncArgEntry& r) { return r.calling_conv; });
    type_facts::append_type_facts_columns(builder, "arg_", [](const FuncArgEntry& r)
        -> const type_facts::TypeFacts& { return r.facts; });
    return builder.filter_eq("type_ordinal", [](int64_t ordinal) -> std::unique_ptr<xsql::RowIterator> {
        if (ordinal <= 0 || ordinal > static_cast<int64_t>(UINT32_MAX))
            return std::make_unique<FuncArgsInTypeIterator>(0u);
        return std::make_unique<FuncArgsInTypeIterator>(static_cast<uint32_t>(ordinal));
    }, 10.0, 5.0).build();
}

}
}
