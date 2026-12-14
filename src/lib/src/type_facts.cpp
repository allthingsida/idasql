// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <iterator>
#include <limits>
#include <stdexcept>
#include <utility>

#include "type_facts.hpp"

namespace idasql::type_facts {
namespace {

constexpr int max_type_depth = 64;

void check_type(const tinfo_t&, int depth) {
    if (depth > max_type_depth)
        throw std::runtime_error("type facts: type resolution exceeded nesting limit");
}

tinfo_t reference_definition(const tinfo_t& type) {
    const type_t* serialized = nullptr;
    const p_list* fields = nullptr;
    const p_list* comments = nullptr;
    const til_t* til = type.get_til();
    const uint32 ordinal = type.get_ordinal();
    qstring name;
    type.get_type_name(&name);
    bool found = ordinal != 0
        ? get_numbered_type(til, ordinal, &serialized, &fields, nullptr, &comments)
        : get_named_type(til, name.c_str(), NTF_TYPE, &serialized, &fields, nullptr, &comments) != 0;
    if (!found && ordinal == 0) {
        const int32 named_ordinal = get_type_ordinal(til, name.c_str());
        if (named_ordinal > 0)
            found = get_numbered_type(til, static_cast<uint32>(named_ordinal),
                                      &serialized, &fields, nullptr, &comments);
    }
    if (!found || serialized == nullptr)
        throw std::runtime_error(std::string("type facts: unresolved type reference '") + name.c_str() +
                                 "' (ordinal " + std::to_string(ordinal) + ")");
    tinfo_t definition;
    if (!definition.deserialize(til, &serialized, fields ? &fields : nullptr, comments ? &comments : nullptr))
        throw std::runtime_error(std::string("type facts: cannot deserialize type reference '") + name.c_str() + "'");
    return definition;
}

type_t structural_type(const tinfo_t& type) {
    const type_t resolved = type.get_realtype(true);
    if ((resolved & ~TYPE_MODIF_MASK) != BT_UNK) return resolved;
    if (type.is_decl_sue()) return type.get_decltype();
    const type_t forward = type.get_forward_type();
    return is_type_sue(forward) ? forward : resolved;
}

bool incomplete_aggregate(const tinfo_t& type) {
    return (type.get_realtype(true) & ~TYPE_MODIF_MASK) == BT_UNK &&
           is_type_sue(structural_type(type));
}

std::string kind_of(const tinfo_t& type) {
    const type_t rt = structural_type(type);
    const type_t base = get_base_type(rt);
    const type_t full = get_full_type(rt);
    if (base == BT_PTR) return "ptr";
    if (base == BT_ARRAY) return "array";
    if (base == BT_FUNC) return "func";
    if (full == BTF_STRUCT) return "struct";
    if (full == BTF_UNION) return "union";
    if (full == BTF_ENUM) return "enum";
    if (base == BT_BOOL) return "bool";
    static constexpr std::pair<const char*, type_t> canonical[] = {
        {"int", BT_INT}, {"uint", BTF_UINT}, {"char", BTF_CHAR}, {"uchar", BTF_UCHAR},
        {"short", BTF_INT16}, {"ushort", BTF_UINT16}, {"int64", BTF_INT64}, {"uint64", BTF_UINT64},
        {"int8", BTF_INT8}, {"int128", BTF_INT128}, {"uint128", BTF_UINT128},
        {"float", BTF_FLOAT}, {"double", BTF_DOUBLE}, {"ldouble", BTF_LDOUBLE}, {"void", BTF_VOID}
    };
    const tinfo_t bare(type_t(rt & ~TYPE_MODIF_MASK));
    for (const auto& [name, code] : canonical)
        if (bare.equals_to(tinfo_t(code))) return name;
    if (base == BT_UNK || base == BT_VOID) {
        switch (type.get_size()) {
        case 1: return "byte";
        case 2: return "word";
        case 4: return "dword";
        case 8: return "qword";
        case 16: return "oword";
        default: break;
        }
    }
    return "unknown";
}

bool integer_kind(const std::string& kind) {
    static constexpr const char* names[] = {
        "int", "uint", "char", "uchar", "short", "ushort", "int64", "uint64", "int8", "int128", "uint128"
    };
    return std::any_of(std::begin(names), std::end(names),
                       [&](const char* name) { return kind == name; });
}

bool is_named_typeref(const tinfo_t& t) {
    if (!t.is_typeref()) return false;
    if (t.get_ordinal() != 0) return true;
    qstring n;
    return t.get_type_name(&n) && !n.empty();
}

bool same_typeref(const tinfo_t& a, const tinfo_t& b) {
    if (!a.is_typeref() || !b.is_typeref()) return false;
    const uint32 ao = a.get_ordinal();
    const uint32 bo = b.get_ordinal();
    if (ao != 0 && bo != 0) return ao == bo;
    qstring an, bn;
    return a.get_type_name(&an) && b.get_type_name(&bn) && an == bn;
}

tinfo_t resolve_type(const tinfo_t& type, int depth = 0) {
    check_type(type, depth);
    bool unreadable_alias = false;
    if (type.is_typeref()) {
        if (type.is_decl_sue()) return type;
        tinfo_t definition;
        try {
            definition = reference_definition(type);
        } catch (const std::runtime_error&) {
            const type_t real = type.get_realtype(true);
            if ((real & ~TYPE_MODIF_MASK) == BT_UNK) return type;
            if (is_type_sue(real)) {
                tinfo_t named = type;
                named.set_modifiers((real & TYPE_MODIF_MASK) | type.get_modifiers());
                return named;
            }
            unreadable_alias = true;
        }
        if (!unreadable_alias) {
            if (definition.empty()) return type;
            const type_t modifiers = definition.get_modifiers() | type.get_modifiers();
            if ((!is_named_typeref(definition) && is_type_sue(structural_type(definition))) ||
                (incomplete_aggregate(definition) && same_typeref(type, definition))) {
                tinfo_t named = type;
                named.set_modifiers(modifiers);
                return named;
            }
            definition.set_modifiers(modifiers);
            return resolve_type(definition, depth + 1);
        }
    }
    if (type.empty()) return type;
    if (incomplete_aggregate(type)) return type;
    const type_t rt = type.get_realtype(true);
    const type_t modifiers = unreadable_alias
        ? type_t((rt & TYPE_MODIF_MASK) | type.get_modifiers())
        : type.get_modifiers();
    tinfo_t result;
    if (type.is_ptr()) {
        ptr_type_data_t data;
        if (!type.get_ptr_details(&data))
            throw std::runtime_error("type facts: cannot read pointer type");
        data.obj_type = resolve_type(data.obj_type, depth + 1);
        if (!data.closure.empty()) data.closure = resolve_type(data.closure, depth + 1);
        if (!data.parent.empty()) data.parent = resolve_type(data.parent, depth + 1);
        if (!result.create_ptr(data, type_t(rt & ~TYPE_MODIF_MASK)))
            throw std::runtime_error("type facts: cannot resolve pointer type");
    } else if (type.is_array()) {
        array_type_data_t data;
        if (!type.get_array_details(&data))
            throw std::runtime_error("type facts: cannot read array type");
        data.elem_type = resolve_type(data.elem_type, depth + 1);
        if (!result.create_array(data, type_t(rt & ~TYPE_MODIF_MASK)))
            throw std::runtime_error("type facts: cannot resolve array type");
    } else if (type.is_func()) {
        func_type_data_t data;
        if (!type.get_func_details(&data))
            throw std::runtime_error("type facts: cannot read function type");
        data.rettype = resolve_type(data.rettype, depth + 1);
        for (auto& arg : data) arg.type = resolve_type(arg.type, depth + 1);
        if (!result.create_func(data, type_t(rt & ~TYPE_MODIF_MASK)))
            throw std::runtime_error("type facts: cannot resolve function type");
    } else if (unreadable_alias) {
        result = tinfo_t(type_t(rt & ~TYPE_MODIF_MASK));
    } else {
        result = type;
    }
    result.set_modifiers(modifiers);
    return result;
}

std::string print_type(const tinfo_t& type) {
    qstring text;
    if (!type.print(&text))
        throw std::runtime_error("type facts: cannot print resolved type");
    return text.c_str();
}

}

TypeFacts describe_type(const tinfo_t& type) {
    TypeFacts facts;
    check_type(type, 0);
    if (type.empty()) return facts;
    const tinfo_t resolved = resolve_type(type);
    facts.kind = kind_of(resolved);
    const type_t modifiers = resolved.get_modifiers() & TYPE_MODIF_MASK;
    if (modifiers == (BTM_CONST | BTM_VOLATILE)) facts.qualifiers = "const volatile";
    else if (modifiers == BTM_CONST) facts.qualifiers = "const";
    else if (modifiers == BTM_VOLATILE) facts.qualifiers = "volatile";
    if (!resolved.empty()) facts.resolved = print_type(resolved);
    const size_t size = type.get_size();
    if (size != BADSIZE && size <= static_cast<size_t>(std::numeric_limits<int64_t>::max()))
        facts.size = static_cast<int64_t>(size);
    if (integer_kind(facts.kind)) {
        const type_sign_t sign = type.get_sign();
        if (sign == type_signed) facts.signedness = 1;
        else if (sign == type_unsigned) facts.signedness = 0;
    }
    if (facts.kind == "ptr") {
        tinfo_t pointee = type;
        while (pointee.is_ptr()) {
            check_type(pointee, facts.ptr_depth + 1);
            pointee = pointee.get_pointed_object();
            ++facts.ptr_depth;
        }
        check_type(pointee, facts.ptr_depth);
        if (!pointee.empty()) {
            const tinfo_t resolved_pointee = resolve_type(pointee);
            if (!resolved_pointee.empty()) facts.pointee = print_type(resolved_pointee);
            facts.pointee_kind = kind_of(resolved_pointee);
        } else {
            facts.pointee_kind = kind_of(pointee);
        }
    }
    return facts;
}

void emit_type_fact(xsql::FunctionContext& ctx, const TypeFacts& facts, int index) {
    auto text = [&](const std::optional<std::string>& value) {
        if (value) ctx.result_text(*value); else ctx.result_null();
    };
    switch (static_cast<TypeFactColumn>(index)) {
    case TypeFactColumn::kind: ctx.result_text(facts.kind); break;
    case TypeFactColumn::qualifiers: text(facts.qualifiers); break;
    case TypeFactColumn::resolved: ctx.result_text(facts.resolved); break;
    case TypeFactColumn::size:
        if (facts.size) ctx.result_int64(*facts.size); else ctx.result_null();
        break;
    case TypeFactColumn::signedness:
        if (facts.signedness) ctx.result_int(*facts.signedness); else ctx.result_null();
        break;
    case TypeFactColumn::ptr_depth: ctx.result_int(facts.ptr_depth); break;
    case TypeFactColumn::pointee: text(facts.pointee); break;
    case TypeFactColumn::pointee_kind: text(facts.pointee_kind); break;
    default: ctx.result_null(); break;
    }
}

}
