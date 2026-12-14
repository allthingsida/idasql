// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "decompiler.hpp"
#include "function_rowid.hpp"

#include "types_members.hpp"
#include "checkpoints.hpp"

#include <idasql/string_utils.hpp>

#include <xsql/json.hpp>

#include <cctype>
#include <climits>
#include <optional>
#include <sstream>
#include <unordered_map>

namespace idasql {
namespace decompiler {

namespace {

using idasql::format_ea_hex;

std::string preview_pseudocode_line(const std::string& line, size_t max_len = 80) {
    if (line.size() <= max_len) {
        return line;
    }
    return line.substr(0, max_len - 3) + "...";
}

std::string describe_comment_target(ea_t func_addr, ea_t target_ea, item_preciser_t itp) {
    std::ostringstream oss;
    oss << "func_addr=" << format_ea_hex(func_addr)
        << ", ea=" << format_ea_hex(target_ea)
        << ", comment_placement='" << itp_to_name(itp) << "'";
    return oss.str();
}

std::string describe_hexrays_failure(const hexrays_failure_t& hf) {
    qstring desc = hf.desc();
    if (desc.empty()) {
        return "Hex-Rays decompilation failed";
    }
    return std::string(desc.c_str());
}

bool verify_comment_state(cfunc_t* cfunc, const treeloc_t& loc, const char* expected_comment) {
    const char* actual = cfunc->get_user_cmt(loc, RETRIEVE_ALWAYS);
    const std::string actual_text = actual ? actual : "";
    const bool expect_clear = (expected_comment == nullptr || expected_comment[0] == '\0');
    if (expect_clear) {
        return actual_text.empty();
    }
    return actual != nullptr && actual_text == expected_comment;
}

void append_row_context_error(const PseudocodeLine& row) {
    const std::string base = xsql::get_vtab_error();
    if (base.empty()) {
        return;
    }

    std::ostringstream oss;
    oss << base
        << " (selected row line_num=" << row.line_num
        << ", line='" << preview_pseudocode_line(row.text) << "')";
    xsql::set_vtab_error(oss.str());
}

std::string get_function_name_text(ea_t func_addr) {
    qstring name;
    if (get_func_name(&name, func_addr) > 0) {
        return name.c_str();
    }
    return "";
}

const item_preciser_t* all_comment_placements(size_t& count) {
    static const item_preciser_t kPlacements[] = {
        ITP_SEMI, ITP_BLOCK1, ITP_BLOCK2, ITP_CURLY1, ITP_CURLY2, ITP_BRACE1,
        ITP_BRACE2, ITP_COLON, ITP_CASE, ITP_ELSE, ITP_DO, ITP_ASM, ITP_TRY
    };
    count = sizeof(kPlacements) / sizeof(kPlacements[0]);
    return kPlacements;
}

bool clear_user_comments_for_target(
        cfunc_t* cfunc,
        ea_t func_addr,
        ea_t target_ea,
        const char* failure_prefix) {
    size_t placement_count = 0;
    const item_preciser_t* placements = all_comment_placements(placement_count);

    for (size_t i = 0; i < placement_count; ++i) {
        treeloc_t loc;
        loc.ea = target_ea;
        loc.itp = placements[i];
        cfunc->set_user_cmt(loc, nullptr);
    }

    cfunc->save_user_cmts();
    for (size_t i = 0; i < placement_count; ++i) {
        treeloc_t loc;
        loc.ea = target_ea;
        loc.itp = placements[i];
        if (!verify_comment_state(cfunc, loc, nullptr)) {
            xsql::set_vtab_error(
                std::string(failure_prefix) + " (" +
                describe_comment_target(func_addr, target_ea, placements[i]) + ")");
            return false;
        }
    }
    return true;
}

bool user_comment_map_contains(const user_cmts_t* map, const treeloc_t& key) {
    if (map == nullptr) {
        return false;
    }
    return user_cmts_find(map, key) != user_cmts_end(map);
}

bool find_current_pseudocode_comment_placement(
        ea_t func_addr,
        int line_num,
        item_preciser_t* out_itp) {
    if (out_itp == nullptr || line_num < 0) {
        return false;
    }

    std::vector<PseudocodeLine> lines;
    if (!collect_pseudocode(lines, func_addr)) {
        return false;
    }

    for (const auto& line : lines) {
        if (line.line_num == line_num && !line.comment.empty()) {
            *out_itp = line.comment_placement;
            return true;
        }
    }
    return false;
}

void append_orphan_rows_from_maps(
        std::vector<OrphanCommentInfo>& rows,
        ea_t func_addr,
        const user_cmts_t* before,
        const user_cmts_t* after) {
    if (before == nullptr) {
        return;
    }

    const std::string func_name = get_function_name_text(func_addr);
    for (auto it = user_cmts_begin(before); it != user_cmts_end(before); it = user_cmts_next(it)) {
        const treeloc_t& loc = user_cmts_first(it);
        if (user_comment_map_contains(after, loc)) {
            continue;
        }

        const citem_cmt_t& cmt = user_cmts_second(it);
        OrphanCommentInfo row;
        row.ordinal = static_cast<uint32_t>(rows.size());
        row.func_addr = func_addr;
        row.func_name = func_name;
        row.ea = loc.ea;
        row.comment_placement = loc.itp;
        row.orphan_comment = cmt.c_str();
        rows.push_back(std::move(row));
    }
}

std::string build_orphan_comments_json(const std::vector<OrphanCommentInfo>& rows) {
    xsql::json arr = xsql::json::array();
    arr.get_ref<xsql::json::array_t&>().reserve(rows.size());

    for (const auto& row : rows) {
        arr.push_back({
            {"addr", row.ea != BADADDR ? static_cast<int64_t>(row.ea) : 0},
            {"comment_placement", itp_to_name(row.comment_placement)},
            {"comment", row.orphan_comment}
        });
    }

    return arr.dump();
}

}

bool init_hexrays() {
    static bool initialized = false;

    if (!initialized) {
        initialized = true;
        hexrays_available() = init_hexrays_plugin();
    }
    return hexrays_available();
}

void invalidate_decompiler_cache(ea_t ea) {
    if (!hexrays_available()) return;
    const ea_t f_start = idasql_func_start(ea);
    if (f_start != BADADDR) {
        mark_cfunc_dirty(f_start, false);
    }
}

cfuncptr_t decompile_for_read(ea_t ea, hexrays_failure_t* hf, int decomp_flags) {
    checkpoints::ScopedDerivedWrites derived;
    return idasql_decompile(ea, hf, decomp_flags);
}

bool parse_callee_decl(const char* decl_text, tinfo_t& out_tif, qstring* out_name) {
    out_tif.clear();
    if (out_name != nullptr) out_name->clear();
    if (decl_text == nullptr || *decl_text == '\0') {
        return false;
    }

    std::string decl = decl_text;
    while (!decl.empty() && std::isspace(static_cast<unsigned char>(decl.back()))) {
        decl.pop_back();
    }
    if (decl.empty()) {
        return false;
    }
    if (decl.back() != ';') {
        decl.push_back(';');
    }

    qstring parsed_name;
    bool ok = parse_decl(&out_tif, &parsed_name, nullptr, decl.c_str(), PT_SIL);
    if (!ok) {
        const size_t open_paren = decl.find('(');
        const bool looks_like_funcptr = decl.find("(*") != std::string::npos
            || decl.find("(__") != std::string::npos;
        if (open_paren != std::string::npos && !looks_like_funcptr) {
            std::string named_decl = decl;
            named_decl.insert(open_paren, " __idasql_callee");
            ok = parse_decl(&out_tif, &parsed_name, nullptr, named_decl.c_str(), PT_SIL);
        }
    }
    if (!ok) {
        return false;
    }

    if (out_tif.is_funcptr()) {
        out_tif = out_tif.get_pointed_object();
    } else if (!out_tif.is_func() && out_tif.is_ptr()) {
        tinfo_t pointed = out_tif.get_pointed_object();
        if (pointed.is_func()) {
            out_tif = pointed;
        }
    }

    if (out_name != nullptr && parsed_name != "__idasql_callee") {
        *out_name = parsed_name;
    }
    return out_tif.is_func();
}

bool apply_callee_tinfo_at(ea_t call_ea, const tinfo_t& tif, const char* name) {
    if (!hexrays_available()) return false;
    if (call_ea == BADADDR || call_ea == 0) return false;
    const ea_t f_start = idasql_func_start(call_ea);
    if (f_start == BADADDR) return false;

    const bool ok = apply_callee_tinfo(call_ea, tif);
    if (ok) {
        udcall_map_t udcalls;
        restore_user_defined_calls(&udcalls, f_start);

        udcall_t& udc = udcalls[call_ea];
        udc.tif = tif;
        qstring direct_name;
        insn_t insn;
        if (decode_insn(&insn, call_ea) > 0) {
            for (int i = 0; i < UA_MAXOP; ++i) {
                const op_t& op = insn.ops[i];
                if (op.type == o_void) break;
                if (op.type == o_near || op.type == o_far) {
                    const ea_t target = get_first_fcref_from(call_ea);
                    if (target != BADADDR) get_name(&direct_name, target);
                    break;
                }
            }
        }
        if (!direct_name.empty()) {
            udc.name = direct_name.c_str();
        } else {
            udc.name = (name != nullptr && name[0] != '\0') ? name : "callee";
        }
        save_user_defined_calls(f_start, udcalls);

        invalidate_decompiler_cache(call_ea);
    }
    return ok;
}

bool clear_callee_tinfo_at(ea_t call_ea) {
    if (!hexrays_available()) return false;
    if (call_ea == BADADDR || call_ea == 0) return false;
    const ea_t f_start = idasql_func_start(call_ea);
    if (f_start == BADADDR) return false;

    del_op_tinfo(call_ea, 0);

    udcall_map_t udcalls;
    restore_user_defined_calls(&udcalls, f_start);
    auto it = udcalls.find(call_ea);
    if (it != udcalls.end()) {
        udcalls.erase(it);
        save_user_defined_calls(f_start, udcalls);
    }

    invalidate_decompiler_cache(call_ea);
    return true;
}

bool get_callee_tinfo_at(ea_t call_ea, tinfo_t& out_tif) {
    out_tif.clear();
    if (call_ea == BADADDR || call_ea == 0) return false;
    if (get_op_tinfo(&out_tif, call_ea, 0)) {
        return true;
    }
    if (!hexrays_available()) {
        return false;
    }

    const ea_t f_start = idasql_func_start(call_ea);
    if (f_start == BADADDR) {
        return false;
    }

    udcall_map_t udcalls;
    if (!restore_user_defined_calls(&udcalls, f_start)) {
        return false;
    }

    auto it = udcalls.find(call_ea);
    if (it == udcalls.end()) {
        return false;
    }
    if (it->second.tif.empty()) {
        return false;
    }

    out_tif = it->second.tif;
    return true;
}

bool get_call_arg_addrs(ea_t call_ea, eavec_t& out_addrs) {
    out_addrs.clear();
    if (call_ea == BADADDR || call_ea == 0) return false;
    return get_arg_addrs(&out_addrs, call_ea);
}

const char* itp_to_name(item_preciser_t itp) {
    switch (itp) {
        case ITP_SEMI:   return "semi";
        case ITP_BLOCK1: return "block1";
        case ITP_BLOCK2: return "block2";
        case ITP_CURLY1: return "curly1";
        case ITP_CURLY2: return "curly2";
        case ITP_BRACE1: return "brace1";
        case ITP_BRACE2: return "brace2";
        case ITP_COLON:  return "colon";
        case ITP_CASE:   return "case";
        case ITP_ELSE:   return "else";
        case ITP_DO:     return "do";
        case ITP_ASM:    return "asm";
        case ITP_TRY:    return "try";
        default:         return "semi";
    }
}

item_preciser_t name_to_itp(const char* name) {
    if (!name || !name[0]) return ITP_SEMI;
    if (stricmp(name, "block1") == 0) return ITP_BLOCK1;
    if (stricmp(name, "block2") == 0) return ITP_BLOCK2;
    if (stricmp(name, "curly1") == 0) return ITP_CURLY1;
    if (stricmp(name, "curly2") == 0) return ITP_CURLY2;
    if (stricmp(name, "brace1") == 0) return ITP_BRACE1;
    if (stricmp(name, "brace2") == 0) return ITP_BRACE2;
    if (stricmp(name, "colon") == 0)  return ITP_COLON;
    if (stricmp(name, "case") == 0)   return ITP_CASE;
    if (stricmp(name, "else") == 0)   return ITP_ELSE;
    if (stricmp(name, "do") == 0)     return ITP_DO;
    if (stricmp(name, "asm") == 0)    return ITP_ASM;
    if (stricmp(name, "try") == 0)    return ITP_TRY;
    return ITP_SEMI;
}

std::string get_full_ctype_name(ctype_t op) {
    const char* name = get_ctype_name(op);
    if (!name || !name[0]) return "";
    if (op < cit_empty) {
        return std::string("cot_") + name;
    } else {
        return std::string("cit_") + name;
    }
}

ea_t extract_line_ea(cfunc_t* cfunc, const qstring& raw_line) {
    const char* p = raw_line.c_str();
    while (*p) {
        if (*p == COLOR_ON && *(p + 1) == COLOR_ADDR) {
            p += 2;
            char hex[17] = {};
            for (int i = 0; i < 16; i++) {
                if (!p[i]) return BADADDR;
                hex[i] = p[i];
            }
            uint64_t val = strtoull(hex, nullptr, 16);
            uint32_t anchor = static_cast<uint32_t>(val);
            uint32_t anchor_type = (anchor >> 30) & 0x3;
            if (anchor_type != 0) return BADADDR;
            uint32_t idx = anchor & 0x3FFFFFFF;
            if (idx >= cfunc->treeitems.size()) return BADADDR;
            citem_t* item = cfunc->treeitems[idx];
            return item ? item->ea : BADADDR;
        }
        p++;
    }
    return BADADDR;
}

bool collect_pseudocode(std::vector<PseudocodeLine>& lines, ea_t func_addr) {
    lines.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;

    const strvec_t& sv = cfunc->get_pseudocode();

    for (size_t i = 0; i < sv.size(); i++) {
        PseudocodeLine pl;
        pl.func_addr = func_addr;
        pl.line_num = static_cast<int>(i);

        pl.ea = extract_line_ea(&*cfunc, sv[i].line);

        qstring clean;
        tag_remove(&clean, sv[i].line);
        pl.text = clean.c_str();

        lines.push_back(pl);
    }

    user_cmts_t* cmts = restore_user_cmts(func_addr);
    if (cmts) {
        std::unordered_map<ea_t, std::vector<size_t>> ea_to_lines;
        for (size_t idx = 0; idx < lines.size(); ++idx) {
            ea_to_lines[lines[idx].ea].push_back(idx);
        }

        for (auto it = user_cmts_begin(cmts); it != user_cmts_end(cmts); it = user_cmts_next(it)) {
            const treeloc_t& loc = user_cmts_first(it);
            const citem_cmt_t& cmt = user_cmts_second(it);
            auto found = ea_to_lines.find(loc.ea);
            if (found != ea_to_lines.end()) {
                for (size_t idx : found->second) {
                    if (lines[idx].comment.empty()) {
                        lines[idx].comment = cmt.c_str();
                        lines[idx].comment_placement = loc.itp;
                        break;
                    }
                }
            }
        }
        user_cmts_free(cmts);
    }

    return true;
}

void collect_all_pseudocode(std::vector<PseudocodeLine>& lines) {
    lines.clear();

    if (!hexrays_available()) return;

    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; i++) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        std::vector<PseudocodeLine> func_lines;
        if (collect_pseudocode(func_lines, f_start)) {
            lines.insert(lines.end(), func_lines.begin(), func_lines.end());
        }
    }
}

bool collect_orphan_comments(std::vector<OrphanCommentInfo>& rows, ea_t func_addr) {
    rows.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;
    if (!cfunc->has_orphan_cmts()) return true;

    user_cmts_t* before = restore_user_cmts(func_addr);
    if (before == nullptr) return true;

    cfunc->del_orphan_cmts();
    append_orphan_rows_from_maps(rows, func_addr, before, cfunc->user_cmts);
    user_cmts_free(before);

    invalidate_decompiler_cache(func_addr);
    return true;
}

void collect_all_orphan_comments(std::vector<OrphanCommentInfo>& rows) {
    rows.clear();

    if (!hexrays_available()) return;

    rows.reserve(get_func_qty());
    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; i++) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        std::vector<OrphanCommentInfo> func_rows;
        if (collect_orphan_comments(func_rows, f_start) && !func_rows.empty()) {
            rows.insert(rows.end(), func_rows.begin(), func_rows.end());
        }
    }
}

bool collect_orphan_comment_group(OrphanCommentGroupInfo& row, ea_t func_addr) {
    row = OrphanCommentGroupInfo{};
    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;
    row.func_addr = func_addr;

    std::vector<OrphanCommentInfo> precise_rows;
    if (!collect_orphan_comments(precise_rows, func_addr)) {
        return false;
    }

    if (precise_rows.empty()) {
        row.func_name = get_function_name_text(func_addr);
        row.orphan_comments_json = "[]";
        return true;
    }

    row.func_name = precise_rows.front().func_name;
    row.orphan_count = static_cast<int>(precise_rows.size());
    row.orphan_comments_json = build_orphan_comments_json(precise_rows);
    return true;
}

void collect_all_orphan_comment_groups(std::vector<OrphanCommentGroupInfo>& rows) {
    rows.clear();

    if (!hexrays_available()) return;

    rows.reserve(get_func_qty() / 4 + 1);
    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; i++) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        OrphanCommentGroupInfo row;
        if (!collect_orphan_comment_group(row, f_start)) {
            continue;
        }
        if (row.orphan_count == 0) {
            continue;
        }
        rows.push_back(std::move(row));
    }
}

bool collect_lvars(std::vector<LvarInfo>& vars, ea_t func_addr) {
    vars.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;

    lvars_t* lvars = cfunc->get_lvars();
    if (!lvars) return false;

    for (size_t i = 0; i < lvars->size(); i++) {
        const lvar_t& lv = (*lvars)[i];

        LvarInfo vi;
        vi.func_addr = func_addr;
        vi.idx = static_cast<int>(i);
        vi.name = lv.name.c_str();

        qstring type_str;
        lv.type().print(&type_str);
        vi.type = type_str.c_str();
        vi.comment = lv.cmt.c_str();

        vi.size = lv.width;
        vi.is_arg = lv.is_arg_var();
        vi.is_result = lv.is_result_var();
        vi.is_stk_var = lv.is_stk_var();
        vi.is_reg_var = lv.is_reg_var();
        vi.stkoff = vi.is_stk_var ? lv.get_stkoff() : 0;
        vi.mreg = vi.is_reg_var ? lv.location.reg1() : mr_none;

        vars.push_back(vi);
    }

    return true;
}

void collect_all_lvars(std::vector<LvarInfo>& vars) {
    vars.clear();

    if (!hexrays_available()) return;

    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; i++) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        std::vector<LvarInfo> func_vars;
        if (collect_lvars(func_vars, f_start)) {
            vars.insert(vars.end(), func_vars.begin(), func_vars.end());
        }
    }
}

static citem_t* current_parent_item(ctree_parentee_t* visitor) {
    if (visitor == nullptr) return nullptr;
#if IDASQL_HAS_PARENT_ITEM
    return visitor->parent_item();
#else
    return visitor->parents.empty() ? nullptr : visitor->parents.back();
#endif
}

ctree_collector_t::ctree_collector_t(std::vector<CtreeItem>& items_, cfunc_t* cfunc_, ea_t func_addr_)
    : ctree_parentee_t(false), items(items_), cfunc(cfunc_), func_addr(func_addr_), next_id(0) {}

int idaapi ctree_collector_t::visit_insn(cinsn_t* insn) {
    int my_id = next_id++;
    item_ids[insn] = my_id;

    CtreeItem ci;
    ci.func_addr = func_addr;
    ci.item_id = my_id;
    ci.is_expr = false;
    ci.op = insn->op;
    ci.op_name = get_full_ctype_name(insn->op);
    ci.ea = insn->ea;
    ci.label_num = insn->label_num;
    ci.depth = static_cast<int>(parents.size());
    if (insn->op == cit_goto && insn->cgoto != nullptr) {
        ci.goto_label_num = insn->cgoto->label_num;
    }

    citem_t* p = current_parent_item(this);
    if (p) {
        auto it = item_ids.find(p);
        if (it != item_ids.end()) ci.parent_id = it->second;
    }

    items.push_back(ci);
    return 0;
}

int idaapi ctree_collector_t::visit_expr(cexpr_t* expr) {
    int my_id = next_id++;
    item_ids[expr] = my_id;

    CtreeItem ci;
    ci.func_addr = func_addr;
    ci.item_id = my_id;
    ci.is_expr = true;
    ci.op = expr->op;
    ci.op_name = get_full_ctype_name(expr->op);
    ci.ea = expr->ea;
    ci.label_num = expr->label_num;
    ci.depth = static_cast<int>(parents.size());

    citem_t* p = current_parent_item(this);
    if (p) {
        auto it = item_ids.find(p);
        if (it != item_ids.end()) ci.parent_id = it->second;
    }

    switch (expr->op) {
        case cot_var:
            ci.var_idx = expr->v.idx;
            if (cfunc && ci.var_idx >= 0
                    && static_cast<size_t>(ci.var_idx) < cfunc->get_lvars()->size()) {
                const lvar_t& lv = (*cfunc->get_lvars())[static_cast<size_t>(ci.var_idx)];
                ci.var_name = lv.name.c_str();
                ci.var_is_stk = lv.is_stk_var();
                ci.var_is_reg = lv.is_reg_var();
                ci.var_is_arg = lv.is_arg_var();
            }
            break;
        case cot_obj:
            ci.obj_ea = expr->obj_ea;
            {
                qstring name;
                if (get_name(&name, expr->obj_ea) > 0) {
                    ci.obj_name = name.c_str();
                }
            }
            break;
        case cot_num:
            ci.num_value = expr->numval();
            break;
        case cot_str:
            if (expr->string) ci.str_value = expr->string;
            break;
        case cot_helper:
            if (expr->helper) ci.helper_name = expr->helper;
            break;
        case cot_memref:
        case cot_memptr:
            ci.member_offset = expr->m;
            break;
        default:
            break;
    }

    items.push_back(ci);
    return 0;
}

void ctree_collector_t::resolve_child_ids() {
    std::vector<citem_t*> items_by_id(static_cast<size_t>(next_id), nullptr);
    for (const auto& kv : item_ids) {
        if (kv.second >= 0 && kv.second < next_id) {
            items_by_id[static_cast<size_t>(kv.second)] = kv.first;
        }
    }

    for (auto& ci : items) {
        if (ci.item_id < 0 || ci.item_id >= next_id) continue;

        citem_t* item = items_by_id[static_cast<size_t>(ci.item_id)];
        if (!item) continue;

        if (ci.is_expr) {
            cexpr_t* expr = static_cast<cexpr_t*>(item);

            if (expr->x) {
                auto it = item_ids.find(expr->x);
                if (it != item_ids.end()) ci.x_id = it->second;
            }
            if (expr->y && expr->op != cot_call) {
                auto it = item_ids.find(expr->y);
                if (it != item_ids.end()) ci.y_id = it->second;
            }
            if (expr->z) {
                auto it = item_ids.find(expr->z);
                if (it != item_ids.end()) ci.z_id = it->second;
            }
        } else {
            cinsn_t* insn = static_cast<cinsn_t*>(item);

            switch (insn->op) {
                case cit_if:
                    if (insn->cif) {
                        auto cond_it = item_ids.find(&insn->cif->expr);
                        if (cond_it != item_ids.end()) ci.cond_id = cond_it->second;
                        if (insn->cif->ithen) {
                            auto it = item_ids.find(insn->cif->ithen);
                            if (it != item_ids.end()) ci.then_id = it->second;
                        }
                        if (insn->cif->ielse) {
                            auto it = item_ids.find(insn->cif->ielse);
                            if (it != item_ids.end()) ci.else_id = it->second;
                        }
                    }
                    break;
                case cit_for:
                    if (insn->cfor) {
                        auto cond_it = item_ids.find(&insn->cfor->expr);
                        if (cond_it != item_ids.end()) ci.cond_id = cond_it->second;
                        auto init_it = item_ids.find(&insn->cfor->init);
                        if (init_it != item_ids.end()) ci.init_id = init_it->second;
                        auto step_it = item_ids.find(&insn->cfor->step);
                        if (step_it != item_ids.end()) ci.step_id = step_it->second;
                        if (insn->cfor->body) {
                            auto it = item_ids.find(insn->cfor->body);
                            if (it != item_ids.end()) ci.body_id = it->second;
                        }
                    }
                    break;
                case cit_while:
                    if (insn->cwhile) {
                        auto cond_it = item_ids.find(&insn->cwhile->expr);
                        if (cond_it != item_ids.end()) ci.cond_id = cond_it->second;
                        if (insn->cwhile->body) {
                            auto it = item_ids.find(insn->cwhile->body);
                            if (it != item_ids.end()) ci.body_id = it->second;
                        }
                    }
                    break;
                case cit_do:
                    if (insn->cdo) {
                        auto cond_it = item_ids.find(&insn->cdo->expr);
                        if (cond_it != item_ids.end()) ci.cond_id = cond_it->second;
                        if (insn->cdo->body) {
                            auto it = item_ids.find(insn->cdo->body);
                            if (it != item_ids.end()) ci.body_id = it->second;
                        }
                    }
                    break;
                case cit_return:
                    if (insn->creturn) {
                        auto it = item_ids.find(&insn->creturn->expr);
                        if (it != item_ids.end()) ci.x_id = it->second;
                    }
                    break;
                case cit_expr:
                    if (insn->cexpr) {
                        auto it = item_ids.find(insn->cexpr);
                        if (it != item_ids.end()) ci.x_id = it->second;
                    }
                    break;
                default:
                    break;
            }
        }
    }
}

bool collect_ctree(std::vector<CtreeItem>& items, ea_t func_addr) {
    items.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;

    ctree_collector_t collector(items, &*cfunc, func_addr);
    collector.apply_to(&cfunc->body, nullptr);
    collector.resolve_child_ids();

    return true;
}

static std::string default_label_name(int label_num) {
    return "LABEL_" + std::to_string(label_num);
}

bool collect_ctree_labels(std::vector<CtreeLabelInfo>& rows, ea_t func_addr) {
    rows.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;

    std::vector<CtreeItem> items;
    if (!collect_ctree(items, func_addr)) {
        return false;
    }

    std::map<int, CtreeLabelInfo> label_map;
    for (const CtreeItem& item : items) {
        if (item.label_num < 0) continue;
        auto it = label_map.find(item.label_num);
        if (it != label_map.end()) continue;

        CtreeLabelInfo info;
        info.func_addr = func_addr;
        info.label_num = item.label_num;
        info.name = default_label_name(item.label_num);
        info.item_id = item.item_id;
        info.item_ea = item.ea;
        info.is_user_defined = false;
        label_map[item.label_num] = std::move(info);
    }

    user_labels_t* user_labels = restore_user_labels(func_addr, &*cfunc);
    if (user_labels != nullptr) {
        for (auto it = user_labels_begin(user_labels); it != user_labels_end(user_labels); it = user_labels_next(it)) {
            const int label_num = user_labels_first(it);
            const qstring& user_name = user_labels_second(it);

            auto dst = label_map.find(label_num);
            if (dst == label_map.end()) {
                CtreeLabelInfo info;
                info.func_addr = func_addr;
                info.label_num = label_num;
                info.item_id = -1;
                info.item_ea = BADADDR;
                info.name = default_label_name(label_num);
                info.is_user_defined = false;

                citem_t* label_item = cfunc->find_label(label_num);
                if (label_item != nullptr) {
                    info.item_ea = label_item->ea;
                    for (const CtreeItem& item : items) {
                        if (item.label_num == label_num) {
                            info.item_id = item.item_id;
                            break;
                        }
                    }
                }

                dst = label_map.insert({label_num, info}).first;
            }

            dst->second.name = user_name.c_str();
            dst->second.is_user_defined = true;
        }
        user_labels_free(user_labels);
    }

    rows.reserve(label_map.size());
    for (const auto& kv : label_map) {
        rows.push_back(kv.second);
    }
    return true;
}

void collect_all_ctree_labels(std::vector<CtreeLabelInfo>& rows) {
    rows.clear();

    if (!hexrays_available()) return;

    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; i++) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        std::vector<CtreeLabelInfo> func_rows;
        if (collect_ctree_labels(func_rows, f_start)) {
            rows.insert(rows.end(), func_rows.begin(), func_rows.end());
        }
    }
}

call_args_collector_t::call_args_collector_t(std::vector<CallArgInfo>& args_, cfunc_t* cfunc_, ea_t func_addr_,
                                           bool render_arg_text_)
    : ctree_parentee_t(false), args(args_), cfunc(cfunc_), func_addr(func_addr_), next_id(0),
      render_arg_text(render_arg_text_) {}

int idaapi call_args_collector_t::visit_insn(cinsn_t* insn) {
    item_ids[insn] = next_id++;
    return 0;
}

int idaapi call_args_collector_t::visit_expr(cexpr_t* expr) {
    item_ids[expr] = next_id++;

    if (expr->op == cot_call && expr->a) {
        PendingCall pc;
        pc.call = expr;
        pc.call_ea = expr->ea;
        if (expr->x != nullptr) {
            if (expr->x->op == cot_obj) {
                qstring name;
                if (get_name(&name, expr->x->obj_ea) > 0) {
                    pc.call_obj_name = name.c_str();
                }
            } else if (expr->x->op == cot_helper && expr->x->helper != nullptr) {
                pc.call_helper_name = expr->x->helper;
            }
        }

        const carglist_t& arglist = *expr->a;
        pc.arg_ptrs.reserve(arglist.size());
        for (size_t i = 0; i < arglist.size(); i++) {
            pc.arg_ptrs.push_back(&arglist[i]);
        }

        pending_calls.push_back(std::move(pc));
    }

    return 0;
}

void call_args_collector_t::finalize() {
    for (const PendingCall& pc : pending_calls) {
        auto call_it = item_ids.find(pc.call);
        if (call_it == item_ids.end()) continue;
        const int call_id = call_it->second;

        for (size_t i = 0; i < pc.arg_ptrs.size(); i++) {
            const carg_t& arg = *pc.arg_ptrs[i];

            auto arg_it = item_ids.find((citem_t*)&arg);
            if (arg_it == item_ids.end()) continue;

            CallArgInfo ai;
            ai.func_addr = func_addr;
            ai.call_item_id = call_id;
            ai.call_ea = pc.call_ea;
            ai.call_obj_name = pc.call_obj_name;
            ai.call_helper_name = pc.call_helper_name;
            ai.arg_idx = static_cast<int>(i);
            ai.arg_item_id = arg_it->second;
            ai.arg_op = get_full_ctype_name(arg.op);
            if (render_arg_text) {
                qstring text;
                arg.print1(&text, cfunc);
                tag_remove(&text);
                ai.arg_text = text.c_str();
            }

            switch (arg.op) {
                case cot_var:
                    ai.arg_var_idx = arg.v.idx;
                    if (cfunc && ai.arg_var_idx >= 0
                            && static_cast<size_t>(ai.arg_var_idx) < cfunc->get_lvars()->size()) {
                        const lvar_t& lv =
                            (*cfunc->get_lvars())[static_cast<size_t>(ai.arg_var_idx)];
                        ai.arg_var_name = lv.name.c_str();
                        ai.arg_var_is_stk = lv.is_stk_var();
                        ai.arg_var_is_arg = lv.is_arg_var();
                    }
                    break;
                case cot_obj:
                    ai.arg_obj_ea = arg.obj_ea;
                    {
                        qstring name;
                        if (get_name(&name, arg.obj_ea) > 0) {
                            ai.arg_obj_name = name.c_str();
                        }
                    }
                    break;
                case cot_num:
                    ai.arg_num_value = arg.numval();
                    break;
                case cot_str:
                    if (arg.string) ai.arg_str_value = arg.string;
                    break;
                default:
                    break;
            }

            args.push_back(ai);
        }
    }
}

bool collect_call_args(std::vector<CallArgInfo>& args, ea_t func_addr, bool render_arg_text) {
    args.clear();

    if (!hexrays_available()) return false;

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) return false;
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return false;

    call_args_collector_t collector(args, &*cfunc, func_addr, render_arg_text);
    collector.apply_to(&cfunc->body, nullptr);
    collector.finalize();

    return true;
}

static int64_t pseudocode_rowid(const PseudocodeLine& r) {
    return idasql::detail::pack_function_rowid(r.func_addr, static_cast<size_t>(r.line_num));
}
static int64_t orphan_rowid(const OrphanCommentInfo& r) {
    return idasql::detail::pack_function_rowid(r.func_addr, r.ordinal);
}
static int64_t orphan_group_rowid(const OrphanCommentGroupInfo& r) {
    return idasql::detail::pack_function_rowid(r.func_addr, 0);
}
static int64_t lvar_rowid(const LvarInfo& r) {
    return idasql::detail::pack_function_rowid(r.func_addr, static_cast<size_t>(r.idx));
}
static int64_t ctree_rowid(const CtreeItem& r) {
    return idasql::detail::pack_function_rowid(r.func_addr, static_cast<size_t>(r.item_id));
}

PseudocodeInFuncIterator::PseudocodeInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_pseudocode(lines_, func_addr);
}

bool PseudocodeInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (lines_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < lines_.size()) { ++idx_; return true; }
    idx_ = lines_.size();
    return false;
}

bool PseudocodeInFuncIterator::eof() const { return started_ && idx_ >= lines_.size(); }

void PseudocodeInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= lines_.size()) { ctx.result_null(); return; }
    const auto& line = lines_[idx_];
    switch (col) {
        case 0: ctx.result_int64(line.func_addr); break;
        case 1: ctx.result_int(line.line_num); break;
        case 2: ctx.result_text(line.text.c_str()); break;
        case 3:
            if (line.ea != BADADDR) ctx.result_int64(line.ea);
            else ctx.result_null();
            break;
        case 4:
            if (!line.comment.empty())
                ctx.result_text(line.comment.c_str());
            else
                ctx.result_null();
            break;
        case 5:
            ctx.result_text_static(itp_to_name(line.comment_placement));
            break;
    }
}

int64_t PseudocodeInFuncIterator::rowid() const {
    return idx_ < lines_.size() ? pseudocode_rowid(lines_[idx_]) : -1;
}

PseudocodeAtEaIterator::PseudocodeAtEaIterator(ea_t ea) {
    idasql_for_each_owner_of(ea, [&](ea_t f_start) {
        std::vector<PseudocodeLine> all;
        collect_pseudocode(all, f_start);
        for (const auto& line : all) {
            if (line.ea == ea) {
                lines_.push_back(line);
            }
        }
    });
}

bool PseudocodeAtEaIterator::next() {
    if (!started_) {
        started_ = true;
        if (lines_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < lines_.size()) { ++idx_; return true; }
    idx_ = lines_.size();
    return false;
}

bool PseudocodeAtEaIterator::eof() const { return started_ && idx_ >= lines_.size(); }

void PseudocodeAtEaIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= lines_.size()) { ctx.result_null(); return; }
    const auto& line = lines_[idx_];
    switch (col) {
        case 0: ctx.result_int64(line.func_addr); break;
        case 1: ctx.result_int(line.line_num); break;
        case 2: ctx.result_text(line.text.c_str()); break;
        case 3:
            if (line.ea != BADADDR) ctx.result_int64(line.ea);
            else ctx.result_null();
            break;
        case 4:
            if (!line.comment.empty()) ctx.result_text(line.comment.c_str());
            else ctx.result_null();
            break;
        case 5: ctx.result_text_static(itp_to_name(line.comment_placement)); break;
        default: ctx.result_null(); break;
    }
}

int64_t PseudocodeAtEaIterator::rowid() const {
    return idx_ < lines_.size() ? pseudocode_rowid(lines_[idx_]) : -1;
}

PseudocodeLineNumIterator::PseudocodeLineNumIterator(int line_num) {
    if (line_num < 0) return;

    size_t func_qty = get_func_qty();
    for (size_t i = 0; i < func_qty; ++i) {
        if ((i & 63u) == 0 && xsql::vtab_interrupted()) {
            xsql::set_vtab_error(
                "query interrupted: timeout while decompiling all functions");
            return;
        }
        const ea_t f_start = idasql_func_ea_by_num(i);
        if (f_start == BADADDR) continue;

        std::vector<PseudocodeLine> func_lines;
        collect_pseudocode(func_lines, f_start);
        for (const auto& line : func_lines) {
            if (line.line_num == line_num) {
                lines_.push_back(line);
            }
        }
    }
}

bool PseudocodeLineNumIterator::next() {
    if (!started_) {
        started_ = true;
        if (lines_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < lines_.size()) { ++idx_; return true; }
    idx_ = lines_.size();
    return false;
}

bool PseudocodeLineNumIterator::eof() const { return started_ && idx_ >= lines_.size(); }

void PseudocodeLineNumIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= lines_.size()) { ctx.result_null(); return; }
    const auto& line = lines_[idx_];
    switch (col) {
        case 0: ctx.result_int64(line.func_addr); break;
        case 1: ctx.result_int(line.line_num); break;
        case 2: ctx.result_text(line.text.c_str()); break;
        case 3:
            if (line.ea != BADADDR) ctx.result_int64(line.ea);
            else ctx.result_null();
            break;
        case 4:
            if (!line.comment.empty()) ctx.result_text(line.comment.c_str());
            else ctx.result_null();
            break;
        case 5: ctx.result_text_static(itp_to_name(line.comment_placement)); break;
        default: ctx.result_null(); break;
    }
}

int64_t PseudocodeLineNumIterator::rowid() const {
    return idx_ < lines_.size() ? pseudocode_rowid(lines_[idx_]) : -1;
}

OrphanCommentsInFuncIterator::OrphanCommentsInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_orphan_comments(rows_, func_addr);
}

bool OrphanCommentsInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (rows_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < rows_.size()) { ++idx_; return true; }
    idx_ = rows_.size();
    return false;
}

bool OrphanCommentsInFuncIterator::eof() const { return started_ && idx_ >= rows_.size(); }

void OrphanCommentsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= rows_.size()) { ctx.result_null(); return; }
    const auto& row = rows_[idx_];
    switch (col) {
        case 0: ctx.result_int64(row.func_addr); break;
        case 1: !row.func_name.empty() ? ctx.result_text(row.func_name.c_str()) : ctx.result_null(); break;
        case 2: row.ea != BADADDR ? ctx.result_int64(row.ea) : ctx.result_null(); break;
        case 3: ctx.result_text(itp_to_name(row.comment_placement)); break;
        case 4: ctx.result_text(row.orphan_comment.c_str()); break;
        default: ctx.result_null(); break;
    }
}

int64_t OrphanCommentsInFuncIterator::rowid() const {
    return idx_ < rows_.size() ? orphan_rowid(rows_[idx_]) : -1;
}

OrphanCommentsAtEaIterator::OrphanCommentsAtEaIterator(ea_t ea) {
    idasql_for_each_owner_of(ea, [&](ea_t f_start) {
        std::vector<OrphanCommentInfo> func_rows;
        if (!collect_orphan_comments(func_rows, f_start)) {
            return;
        }
        for (const auto& row : func_rows) {
            if (row.ea == ea) {
                rows_.push_back(row);
            }
        }
    });
}

bool OrphanCommentsAtEaIterator::next() {
    if (!started_) {
        started_ = true;
        if (rows_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < rows_.size()) { ++idx_; return true; }
    idx_ = rows_.size();
    return false;
}

bool OrphanCommentsAtEaIterator::eof() const { return started_ && idx_ >= rows_.size(); }

void OrphanCommentsAtEaIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= rows_.size()) { ctx.result_null(); return; }
    const auto& row = rows_[idx_];
    switch (col) {
        case 0: ctx.result_int64(row.func_addr); break;
        case 1: !row.func_name.empty() ? ctx.result_text(row.func_name.c_str()) : ctx.result_null(); break;
        case 2: row.ea != BADADDR ? ctx.result_int64(row.ea) : ctx.result_null(); break;
        case 3: ctx.result_text(itp_to_name(row.comment_placement)); break;
        case 4: ctx.result_text(row.orphan_comment.c_str()); break;
        default: ctx.result_null(); break;
    }
}

int64_t OrphanCommentsAtEaIterator::rowid() const {
    return idx_ < rows_.size() ? orphan_rowid(rows_[idx_]) : -1;
}

OrphanCommentGroupsInFuncIterator::OrphanCommentGroupsInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    OrphanCommentGroupInfo row;
    if (collect_orphan_comment_group(row, func_addr) && row.orphan_count > 0) {
        rows_.push_back(std::move(row));
    }
}

bool OrphanCommentGroupsInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (rows_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < rows_.size()) { ++idx_; return true; }
    idx_ = rows_.size();
    return false;
}

bool OrphanCommentGroupsInFuncIterator::eof() const { return started_ && idx_ >= rows_.size(); }

void OrphanCommentGroupsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= rows_.size()) { ctx.result_null(); return; }
    const auto& row = rows_[idx_];
    switch (col) {
        case 0: ctx.result_int64(row.func_addr); break;
        case 1: !row.func_name.empty() ? ctx.result_text(row.func_name.c_str()) : ctx.result_null(); break;
        case 2: ctx.result_int(row.orphan_count); break;
        case 3: ctx.result_text(row.orphan_comments_json.c_str()); break;
        default: ctx.result_null(); break;
    }
}

int64_t OrphanCommentGroupsInFuncIterator::rowid() const {
    return idx_ < rows_.size() ? orphan_group_rowid(rows_[idx_]) : -1;
}

LvarsInFuncIterator::LvarsInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_lvars(vars_, func_addr);
}

bool LvarsInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (vars_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < vars_.size()) { ++idx_; return true; }
    idx_ = vars_.size();
    return false;
}

bool LvarsInFuncIterator::eof() const { return started_ && idx_ >= vars_.size(); }

void LvarsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= vars_.size()) { ctx.result_null(); return; }
    const auto& v = vars_[idx_];
    switch (col) {
        case 0: ctx.result_int64(v.func_addr); break;
        case 1: ctx.result_int(v.idx); break;
        case 2: ctx.result_text(v.name.c_str()); break;
        case 3: ctx.result_text(v.type.c_str()); break;
        case 4:
            if (!v.comment.empty()) ctx.result_text(v.comment.c_str());
            else ctx.result_null();
            break;
        case 5: ctx.result_int(v.size); break;
        case 6: ctx.result_int(v.is_arg ? 1 : 0); break;
        case 7: ctx.result_int(v.is_result ? 1 : 0); break;
        case 8: ctx.result_int(v.is_stk_var ? 1 : 0); break;
        case 9: ctx.result_int(v.is_reg_var ? 1 : 0); break;
        case 10: v.is_stk_var ? ctx.result_int64(v.stkoff) : ctx.result_null(); break;
        case 11: v.is_reg_var ? ctx.result_int(v.mreg) : ctx.result_null(); break;
        default: ctx.result_null(); break;
    }
}

int64_t LvarsInFuncIterator::rowid() const {
    return idx_ < vars_.size() ? lvar_rowid(vars_[idx_]) : -1;
}

static constexpr int kCtreeLabelBits = 24;
static constexpr int64_t kCtreeLabelMask = (int64_t(1) << kCtreeLabelBits) - 1;

static int64_t pack_ctree_label_rowid(ea_t func_addr, int label_num) {
    const int fnum = get_func_num(func_addr);
    if (fnum < 0) return -1;
    return (static_cast<int64_t>(fnum) << kCtreeLabelBits)
         | (static_cast<int64_t>(label_num) & kCtreeLabelMask);
}

CtreeLabelsInFuncIterator::CtreeLabelsInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_ctree_labels(labels_, func_addr);
}

bool CtreeLabelsInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (labels_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < labels_.size()) { ++idx_; return true; }
    idx_ = labels_.size();
    return false;
}

bool CtreeLabelsInFuncIterator::eof() const {
    return started_ && idx_ >= labels_.size();
}

void CtreeLabelsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= labels_.size()) { ctx.result_null(); return; }
    const auto& label = labels_[idx_];
    switch (col) {
        case 0: ctx.result_int64(label.func_addr); break;
        case 1: ctx.result_int(label.label_num); break;
        case 2: ctx.result_text(label.name.c_str()); break;
        case 3: ctx.result_int(label.item_id); break;
        case 4:
            if (label.item_ea != BADADDR) {
                ctx.result_int64(label.item_ea);
            } else {
                ctx.result_null();
            }
            break;
        case 5: ctx.result_int(label.is_user_defined ? 1 : 0); break;
        default: ctx.result_null(); break;
    }
}

int64_t CtreeLabelsInFuncIterator::rowid() const {
    if (idx_ >= labels_.size()) return -1;
    return pack_ctree_label_rowid(labels_[idx_].func_addr, labels_[idx_].label_num);
}

CtreeInFuncIterator::CtreeInFuncIterator(ea_t func_addr) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_ctree(items_, func_addr);
}

bool CtreeInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (items_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < items_.size()) { ++idx_; return true; }
    idx_ = items_.size();
    return false;
}

bool CtreeInFuncIterator::eof() const { return started_ && idx_ >= items_.size(); }

void CtreeInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= items_.size()) { ctx.result_null(); return; }
    const auto& item = items_[idx_];
    switch (col) {
        case 0: ctx.result_int64(item.func_addr); break;
        case 1: ctx.result_int(item.item_id); break;
        case 2: ctx.result_int(item.is_expr ? 1 : 0); break;
        case 3: ctx.result_int(item.op); break;
        case 4: ctx.result_text(item.op_name.c_str()); break;
        case 5: item.ea != BADADDR ? ctx.result_int64(item.ea) : ctx.result_null(); break;
        case 6: item.parent_id >= 0 ? ctx.result_int(item.parent_id) : ctx.result_null(); break;
        case 7: ctx.result_int(item.depth); break;
        case 8: item.x_id >= 0 ? ctx.result_int(item.x_id) : ctx.result_null(); break;
        case 9: item.y_id >= 0 ? ctx.result_int(item.y_id) : ctx.result_null(); break;
        case 10: item.z_id >= 0 ? ctx.result_int(item.z_id) : ctx.result_null(); break;
        case 11: item.cond_id >= 0 ? ctx.result_int(item.cond_id) : ctx.result_null(); break;
        case 12: item.then_id >= 0 ? ctx.result_int(item.then_id) : ctx.result_null(); break;
        case 13: item.else_id >= 0 ? ctx.result_int(item.else_id) : ctx.result_null(); break;
        case 14: item.body_id >= 0 ? ctx.result_int(item.body_id) : ctx.result_null(); break;
        case 15: item.init_id >= 0 ? ctx.result_int(item.init_id) : ctx.result_null(); break;
        case 16: item.step_id >= 0 ? ctx.result_int(item.step_id) : ctx.result_null(); break;
        case 17: item.var_idx >= 0 ? ctx.result_int(item.var_idx) : ctx.result_null(); break;
        case 18: item.obj_ea != BADADDR ? ctx.result_int64(item.obj_ea) : ctx.result_null(); break;
        case 19: item.op == cot_num ? ctx.result_int64(item.num_value) : ctx.result_null(); break;
        case 20: !item.str_value.empty() ? ctx.result_text(item.str_value.c_str()) : ctx.result_null(); break;
        case 21: !item.helper_name.empty() ? ctx.result_text(item.helper_name.c_str()) : ctx.result_null(); break;
        case 22: (item.op == cot_memref || item.op == cot_memptr) ? ctx.result_int64(static_cast<int64_t>(item.member_offset)) : ctx.result_null(); break;
        case 23: !item.var_name.empty() ? ctx.result_text(item.var_name.c_str()) : ctx.result_null(); break;
        case 24: item.op == cot_var ? ctx.result_int(item.var_is_stk ? 1 : 0) : ctx.result_null(); break;
        case 25: item.op == cot_var ? ctx.result_int(item.var_is_reg ? 1 : 0) : ctx.result_null(); break;
        case 26: item.op == cot_var ? ctx.result_int(item.var_is_arg ? 1 : 0) : ctx.result_null(); break;
        case 27: !item.obj_name.empty() ? ctx.result_text(item.obj_name.c_str()) : ctx.result_null(); break;
        case 28: item.label_num >= 0 ? ctx.result_int(item.label_num) : ctx.result_null(); break;
        case 29: item.goto_label_num >= 0 ? ctx.result_int(item.goto_label_num) : ctx.result_null(); break;
        default: ctx.result_null(); break;
    }
}

int64_t CtreeInFuncIterator::rowid() const {
    return idx_ < items_.size() ? ctree_rowid(items_[idx_]) : -1;
}

CallArgsInFuncIterator::CallArgsInFuncIterator(ea_t func_addr, bool render_arg_text) {
    if (!idasql_is_func_start(func_addr)) return;
    collect_call_args(args_, func_addr, render_arg_text);
}

bool CallArgsInFuncIterator::next() {
    if (!started_) {
        started_ = true;
        if (args_.empty()) return false;
        idx_ = 0;
        return true;
    }
    if (idx_ + 1 < args_.size()) { ++idx_; return true; }
    idx_ = args_.size();
    return false;
}

bool CallArgsInFuncIterator::eof() const { return started_ && idx_ >= args_.size(); }

void CallArgsInFuncIterator::column(xsql::FunctionContext& ctx, int col) {
    if (idx_ >= args_.size()) { ctx.result_null(); return; }
    const auto& ai = args_[idx_];
    switch (col) {
        case 0: ctx.result_int64(ai.func_addr); break;
        case 1: ctx.result_int(ai.call_item_id); break;
        case 2: ai.call_ea != BADADDR ? ctx.result_int64(ai.call_ea) : ctx.result_null(); break;
        case 3: !ai.call_obj_name.empty() ? ctx.result_text(ai.call_obj_name.c_str()) : ctx.result_null(); break;
        case 4: !ai.call_helper_name.empty() ? ctx.result_text(ai.call_helper_name.c_str()) : ctx.result_null(); break;
        case 5: ctx.result_int(ai.arg_idx); break;
        case 6: ai.arg_item_id >= 0 ? ctx.result_int(ai.arg_item_id) : ctx.result_null(); break;
        case 7: ctx.result_text(ai.arg_op.c_str()); break;
        case 8: ai.arg_var_idx >= 0 ? ctx.result_int(ai.arg_var_idx) : ctx.result_null(); break;
        case 9: !ai.arg_var_name.empty() ? ctx.result_text(ai.arg_var_name.c_str()) : ctx.result_null(); break;
        case 10: ai.arg_var_idx >= 0 ? ctx.result_int(ai.arg_var_is_stk ? 1 : 0) : ctx.result_null(); break;
        case 11: ai.arg_var_idx >= 0 ? ctx.result_int(ai.arg_var_is_arg ? 1 : 0) : ctx.result_null(); break;
        case 12: ai.arg_obj_ea != BADADDR ? ctx.result_int64(ai.arg_obj_ea) : ctx.result_null(); break;
        case 13: !ai.arg_obj_name.empty() ? ctx.result_text(ai.arg_obj_name.c_str()) : ctx.result_null(); break;
        case 14: ai.arg_op == "cot_num" ? ctx.result_int64(ai.arg_num_value) : ctx.result_null(); break;
        case 15: !ai.arg_str_value.empty() ? ctx.result_text(ai.arg_str_value.c_str()) : ctx.result_null(); break;
        case 16: ctx.result_text(ai.arg_text.c_str()); break;
        default: ctx.result_null(); break;
    }
}

int64_t CallArgsInFuncIterator::rowid() const {
    return idx_ < args_.size() ? idasql::detail::pack_function_rowid(args_[idx_].func_addr, idx_) : -1;
}

bool CtreeGenerator::load_next_func() {
    if (!hexrays_available()) return false;

    size_t func_qty = get_func_qty();
    while (func_idx_ < func_qty) {
        const ea_t f_start = idasql_func_ea_by_num(func_idx_++);
        if (f_start == BADADDR) continue;

        if (collect_ctree(items_, f_start) && !items_.empty()) {
            idx_ = 0;
            return true;
        }
    }
    return false;
}

bool CtreeGenerator::next() {
    if (!started_) {
        started_ = true;
        if (!load_next_func()) return false;
        return true;
    }

    if (idx_ + 1 < items_.size()) {
        ++idx_;
        return true;
    }

    return load_next_func();
}

const CtreeItem& CtreeGenerator::current() const { return items_[idx_]; }

int64_t CtreeGenerator::rowid() const { return ctree_rowid(items_[idx_]); }

bool CallArgsGenerator::load_next_func() {
    if (!hexrays_available()) return false;

    size_t func_qty = get_func_qty();
    while (func_idx_ < func_qty) {
        const ea_t f_start = idasql_func_ea_by_num(func_idx_++);
        if (f_start == BADADDR) continue;

        if (collect_call_args(args_, f_start, render_arg_text_) && !args_.empty()) {
            idx_ = 0;
            return true;
        }
    }
    return false;
}

bool CallArgsGenerator::next() {
    if (!started_) {
        started_ = true;
        if (!load_next_func()) return false;
        return true;
    }

    if (idx_ + 1 < args_.size()) {
        ++idx_;
        return true;
    }

    return load_next_func();
}

const CallArgInfo& CallArgsGenerator::current() const { return args_[idx_]; }

int64_t CallArgsGenerator::rowid() const {
    return idasql::detail::pack_function_rowid(args_[idx_].func_addr, idx_);
}

bool set_decompiler_comment(ea_t func_addr, ea_t target_ea, const char* comment, item_preciser_t itp) {
    if (!hexrays_available()) {
        xsql::set_vtab_error("cannot write pseudocode comment: Hex-Rays decompiler is unavailable");
        return false;
    }
    if (target_ea == BADADDR || target_ea == 0) {
        xsql::set_vtab_error(
            "cannot write pseudocode comment: invalid pseudocode anchor (" +
            describe_comment_target(func_addr, target_ea, itp) + ")");
        return false;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        xsql::set_vtab_error(
            "cannot write pseudocode comment: function not found for " +
            describe_comment_target(func_addr, target_ea, itp));
        return false;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        xsql::set_vtab_error(
            "cannot write pseudocode comment: " + describe_hexrays_failure(hf) +
            " (" + describe_comment_target(func_addr, target_ea, itp) + ")");
        return false;
    }

    treeloc_t loc;
    loc.ea = target_ea;
    loc.itp = itp;

    cfunc->set_user_cmt(loc, (comment && comment[0]) ? comment : nullptr);

    cfunc->save_user_cmts();
    if (!verify_comment_state(&*cfunc, loc, comment)) {
        xsql::set_vtab_error(
            "pseudocode comment write did not persist; likely unsupported anchor or placement (" +
            describe_comment_target(func_addr, target_ea, itp) + ")");
        return false;
    }
    invalidate_decompiler_cache(func_addr);
    return true;
}

bool clear_decompiler_comment_all_placements(ea_t func_addr, ea_t target_ea) {
    if (!hexrays_available()) {
        xsql::set_vtab_error("cannot clear pseudocode comment: Hex-Rays decompiler is unavailable");
        return false;
    }
    if (target_ea == BADADDR || target_ea == 0) {
        xsql::set_vtab_error(
            "cannot clear pseudocode comment: invalid pseudocode anchor (func_addr=" +
            format_ea_hex(func_addr) + ", ea=" + format_ea_hex(target_ea) +
            ", comment_placement='*')");
        return false;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        xsql::set_vtab_error(
            "cannot clear pseudocode comment: function not found for func_addr=" +
            format_ea_hex(func_addr) + ", ea=" + format_ea_hex(target_ea));
        return false;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        xsql::set_vtab_error(
            "cannot clear pseudocode comment: " + describe_hexrays_failure(hf) +
            " (func_addr=" + format_ea_hex(func_addr) +
            ", ea=" + format_ea_hex(target_ea) + ")");
        return false;
    }

    if (!clear_user_comments_for_target(
            &*cfunc,
            func_addr,
            target_ea,
            "pseudocode comment clear did not persist")) {
        return false;
    }
    invalidate_decompiler_cache(func_addr);
    return true;
}

bool delete_orphan_comment(ea_t func_addr, ea_t target_ea, item_preciser_t itp) {
    if (!hexrays_available()) {
        xsql::set_vtab_error("cannot clear orphan comment: Hex-Rays decompiler is unavailable");
        return false;
    }
    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        xsql::set_vtab_error("cannot clear orphan comment: no function contains " + format_ea_hex(func_addr));
        return false;
    }
    func_addr = f_start;
    if (target_ea == BADADDR || target_ea == 0) {
        xsql::set_vtab_error(
            "cannot clear orphan comment: invalid comment coordinate (" +
            describe_comment_target(func_addr, target_ea, itp) + ")");
        return false;
    }

    user_cmts_t* cmts = restore_user_cmts(func_addr);
    if (cmts == nullptr) {
        xsql::set_vtab_error(
            "cannot clear orphan comment: no persisted decompiler comments for " +
            describe_comment_target(func_addr, target_ea, itp));
        return false;
    }

    treeloc_t loc;
    loc.ea = target_ea;
    loc.itp = itp;

    auto it = user_cmts_find(cmts, loc);
    if (it == user_cmts_end(cmts)) {
        user_cmts_free(cmts);
        xsql::set_vtab_error(
            "cannot clear orphan comment: comment not found for " +
            describe_comment_target(func_addr, target_ea, itp));
        return false;
    }

    user_cmts_erase(cmts, it);
    save_user_cmts(func_addr, cmts);
    user_cmts_free(cmts);

    user_cmts_t* verify_cmts = restore_user_cmts(func_addr);
    const bool still_present = user_comment_map_contains(verify_cmts, loc);
    if (verify_cmts != nullptr) {
        user_cmts_free(verify_cmts);
    }
    if (still_present) {
        xsql::set_vtab_error(
            "orphan comment clear did not persist (" +
            describe_comment_target(func_addr, target_ea, itp) + ")");
        return false;
    }

    invalidate_decompiler_cache(func_addr);
    return true;
}

bool get_ctree_item_ea(ea_t func_addr, int item_id, ea_t& out_ea) {
    out_ea = BADADDR;
    if (!hexrays_available()) return false;
    if (item_id < 0) return false;

    std::vector<CtreeItem> items;
    if (!collect_ctree(items, func_addr)) return false;
    for (const CtreeItem& item : items) {
        if (item.item_id != item_id) continue;
        if (item.ea == BADADDR || item.ea == 0) continue;
        out_ea = item.ea;
        return true;
    }
    return false;
}

bool set_union_selection_at_ea(ea_t func_addr, ea_t target_ea, const intvec_t& path) {
    if (!hexrays_available()) return false;
    if (target_ea == BADADDR || target_ea == 0) return false;
    func_addr = idasql_func_start(func_addr);
    if (func_addr == BADADDR) return false;

    user_unions_t* unions = restore_user_unions(func_addr);
    if (!unions) {
        unions = user_unions_new();
        if (!unions) return false;
    }

    const auto end = user_unions_end(unions);
    auto it = user_unions_find(unions, target_ea);

    if (path.empty()) {
        if (it != end) {
            user_unions_erase(unions, it);
        }
    } else if (it == end) {
        user_unions_insert(unions, target_ea, path);
    } else {
        user_unions_second(it) = path;
    }

    save_user_unions(func_addr, unions);
    user_unions_free(unions);
    invalidate_decompiler_cache(func_addr);
    return true;
}

bool set_union_selection_at_item(ea_t func_addr, int item_id, const intvec_t& path) {
    ea_t target_ea = BADADDR;
    if (!get_ctree_item_ea(func_addr, item_id, target_ea)) {
        return false;
    }
    return set_union_selection_at_ea(func_addr, target_ea, path);
}

bool get_union_selection_at_ea(ea_t func_addr, ea_t target_ea, intvec_t& out_path) {
    out_path.clear();
    if (!hexrays_available()) return false;
    if (target_ea == BADADDR || target_ea == 0) return false;
    func_addr = idasql_func_start(func_addr);
    if (func_addr == BADADDR) return false;

    user_unions_t* unions = restore_user_unions(func_addr);
    if (!unions) return false;

    auto it = user_unions_find(unions, target_ea);
    const bool found = (it != user_unions_end(unions));
    if (found) {
        out_path = user_unions_second(it);
    }
    user_unions_free(unions);
    return found;
}

bool get_lvar_snapshot(ea_t func_addr, int lvar_idx, LvarInfo& out) {
    if (!hexrays_available()) return false;
    if (lvar_idx < 0) return false;

    std::vector<LvarInfo> vars;
    if (!collect_lvars(vars, func_addr)) return false;
    if (static_cast<size_t>(lvar_idx) >= vars.size()) return false;

    out = vars[static_cast<size_t>(lvar_idx)];
    return true;
}

static int find_lvar_index(ea_t f_start, const lvar_locator_t& locator) {
    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) return -1;
    lvars_t* lvars = cfunc->get_lvars();
    if (!lvars) return -1;
    for (size_t i = 0; i < lvars->size(); ++i) {
        if (static_cast<const lvar_locator_t&>((*lvars)[i]) == locator)
            return static_cast<int>(i);
    }
    return -1;
}

LvarRenameResult rename_lvar_at_ex(ea_t func_addr, int lvar_idx, const char* new_name) {
    LvarRenameResult result;
    result.func_addr = func_addr;
    result.lvar_idx = lvar_idx;
    result.requested_name = new_name ? new_name : "";

    if (!hexrays_available()) {
        result.success = false;
        result.reason = "hexrays_unavailable";
        return result;
    }
    LvarInfo before{};
    if (!get_lvar_snapshot(func_addr, lvar_idx, before)) {
        result.success = true;
        result.reason = "not_found";
        return result;
    }
    result.before_name = before.name;
    result.after_idx = lvar_idx;

    const std::string requested = new_name ? new_name : "";
    if (requested == before.name) {
        result.success = true;
        result.applied = false;
        result.after_name = before.name;
        result.reason = "unchanged";
        return result;
    }
    if (requested.empty()) {
        result.success = true;
        result.reason = "invalid_name";
        return result;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        result.success = false;
        result.reason = "function_not_found";
        return result;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        result.success = false;
        result.reason = "decompile_failed";
        return result;
    }

    lvars_t* lvars = cfunc->get_lvars();
    if (!lvars || static_cast<size_t>(lvar_idx) >= lvars->size()) {
        result.success = true;
        result.reason = "not_found";
        return result;
    }

    lvar_t& lv = (*lvars)[lvar_idx];

    lvar_saved_info_t lsi;
    lsi.ll = lv;
    lsi.name = new_name;
    lsi.flags = 0;

    bool ok = modify_user_lvar_info(func_addr, MLI_NAME, lsi);
    if (!ok) {
        result.success = false;
        result.reason = "rename_failed";
        return result;
    }

    invalidate_decompiler_cache(func_addr);

    const lvar_locator_t locator = lsi.ll;
    const int after_idx = find_lvar_index(f_start, locator);
    LvarInfo after{};
    if (after_idx < 0 || !get_lvar_snapshot(func_addr, after_idx, after)) {
        result.success = false;
        result.reason = "post_verify_failed";
        return result;
    }

    result.success = true;
    result.after_idx = after_idx;
    result.after_name = after.name;
    if (result.after_name == new_name) {
        result.applied = true;
        return result;
    }

    result.applied = false;
    result.reason = result.after_name.empty() ? "not_nameable" : "not_applied";
    result.warnings.push_back("rename request did not match post-refresh lvar name");
    return result;
}

bool rename_lvar_at(ea_t func_addr, int lvar_idx, const char* new_name) {
    LvarRenameResult r = rename_lvar_at_ex(func_addr, lvar_idx, new_name);
    return r.success && (r.applied || r.reason == "unchanged");
}

LvarRenameResult rename_lvar_by_name_ex(ea_t func_addr, const char* old_name, const char* new_name) {
    LvarRenameResult result;
    result.func_addr = func_addr;
    result.lvar_idx = -1;
    result.target_name = old_name ? old_name : "";
    result.requested_name = new_name ? new_name : "";

    if (!hexrays_available()) {
        result.success = false;
        result.reason = "hexrays_unavailable";
        return result;
    }
    if (!old_name || !old_name[0]) {
        result.success = true;
        result.reason = "invalid_selector";
        return result;
    }

    std::vector<LvarInfo> vars;
    if (!collect_lvars(vars, func_addr)) {
        result.success = false;
        result.reason = "decompile_failed";
        return result;
    }

    std::vector<int> matches;
    matches.reserve(vars.size());
    for (const auto& v : vars) {
        if (v.name == old_name) {
            matches.push_back(v.idx);
        }
    }

    if (matches.empty()) {
        result.success = true;
        result.reason = "not_found";
        return result;
    }
    if (matches.size() > 1) {
        result.success = true;
        result.reason = "ambiguous_name";
        result.warnings.push_back("multiple locals matched selector; use rename_lvar(func_addr, idx, new_name)");
        return result;
    }

    result = rename_lvar_at_ex(func_addr, matches[0], new_name);
    result.target_name = old_name;
    return result;
}

bool get_label_snapshot(ea_t func_addr, int label_num, CtreeLabelInfo& out) {
    if (!hexrays_available()) return false;
    if (label_num < 0) return false;

    std::vector<CtreeLabelInfo> labels;
    if (!collect_ctree_labels(labels, func_addr)) return false;
    for (const auto& label : labels) {
        if (label.label_num != label_num) continue;
        out = label;
        return true;
    }
    return false;
}

LabelRenameResult rename_label_ex(ea_t func_addr, int label_num, const char* new_name) {
    LabelRenameResult result;
    result.func_addr = func_addr;
    result.label_num = label_num;
    result.requested_name = new_name ? new_name : "";

    if (!hexrays_available()) {
        result.success = false;
        result.reason = "hexrays_unavailable";
        return result;
    }
    if (label_num < 0) {
        result.success = true;
        result.reason = "invalid_label";
        return result;
    }
    if (!new_name || !new_name[0]) {
        result.success = true;
        result.reason = "invalid_name";
        return result;
    }

    CtreeLabelInfo before{};
    if (!get_label_snapshot(func_addr, label_num, before)) {
        result.success = true;
        result.reason = "not_found";
        return result;
    }
    result.before_name = before.name;

    if (before.name == new_name) {
        result.success = true;
        result.applied = false;
        result.after_name = before.name;
        result.reason = "unchanged";
        return result;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        result.success = false;
        result.reason = "function_not_found";
        return result;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        result.success = false;
        result.reason = "decompile_failed";
        return result;
    }

    citem_t* label_item = cfunc->find_label(label_num);
    if (label_item == nullptr) {
        result.success = true;
        result.reason = "not_found";
        return result;
    }

    user_labels_t* labels = restore_user_labels(func_addr, &*cfunc);
    if (labels == nullptr) {
        labels = user_labels_new();
    }
    if (labels == nullptr) {
        result.success = false;
        result.reason = "alloc_failed";
        return result;
    }

    const std::string default_name = default_label_name(label_num);
    const bool clear_user_override = (default_name == new_name);
    auto it = user_labels_find(labels, label_num);
    if (clear_user_override) {
        if (it != user_labels_end(labels)) {
            user_labels_erase(labels, it);
        }
    } else if (it == user_labels_end(labels)) {
        user_labels_insert(labels, label_num, qstring(new_name));
    } else {
        user_labels_second(it) = new_name;
    }

    save_user_labels(func_addr, labels);
    user_labels_free(labels);

    invalidate_decompiler_cache(func_addr);

    CtreeLabelInfo after{};
    if (!get_label_snapshot(func_addr, label_num, after)) {
        result.success = false;
        result.reason = "post_verify_failed";
        return result;
    }

    result.success = true;
    result.after_name = after.name;
    if (result.after_name == new_name) {
        result.applied = true;
        return result;
    }

    result.applied = false;
    result.reason = "not_applied";
    result.warnings.push_back("rename request did not match post-refresh label name");
    return result;
}

bool rename_label(ea_t func_addr, int label_num, const char* new_name) {
    LabelRenameResult r = rename_label_ex(func_addr, label_num, new_name);
    return r.success && (r.applied || r.reason == "unchanged");
}

bool set_lvar_type_at(ea_t func_addr, int lvar_idx, const char* type_str) {
    const std::string ctx = "func=" + format_ea_hex(func_addr) +
                            " idx=" + std::to_string(lvar_idx);
    if (!hexrays_available()) {
        xsql::set_vtab_error("cannot set lvar type: Hex-Rays decompiler is unavailable (" + ctx + ")");
        return false;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        xsql::set_vtab_error("cannot set lvar type: function not found (" + ctx + ")");
        return false;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        xsql::set_vtab_error("cannot set lvar type: decompilation failed (" + ctx + ")");
        return false;
    }

    lvars_t* lvars = cfunc->get_lvars();
    if (!lvars || lvar_idx < 0 || static_cast<size_t>(lvar_idx) >= lvars->size()) {
        xsql::set_vtab_error("cannot set lvar type: lvar index out of range (" + ctx + ")");
        return false;
    }

    lvar_t& lv = (*lvars)[lvar_idx];

    qstring current_type_str;
    lv.type().print(&current_type_str);
    if (type_str && current_type_str == type_str) return true;

    tinfo_t tif;
    std::string parse_error;
    if (!idasql::types::parse_type_declarator(type_str ? type_str : "", tif, parse_error)) {
        xsql::set_vtab_error(
            "cannot set lvar type: " + parse_error + " (type '" +
            std::string(type_str ? type_str : "") + "', " + ctx + ")");
        return false;
    }

    const lvar_locator_t locator = lv;
    const bool is_result = lv.is_result_var();
    lvar_uservec_t saved_settings;
    const bool had_settings = restore_user_lvar_settings(&saved_settings, f_start);

    lvar_saved_info_t lsi;
    lsi.ll = locator;
    lsi.type = tif;
    lsi.flags = 0;

    if (!modify_user_lvar_info(func_addr, MLI_TYPE, lsi)) {
        xsql::set_vtab_error("cannot set lvar type: modify_user_lvar_info failed (" + ctx + ")");
        return false;
    }
    invalidate_decompiler_cache(func_addr);

    qstring wanted;
    tif.print(&wanted);
    qstring got;
    {
        const int after_idx = find_lvar_index(f_start, locator);
        if (after_idx >= 0) {
            hexrays_failure_t hf2;
            cfuncptr_t after = decompile_for_read(f_start, &hf2);
            lvars_t* after_lvars = after ? after->get_lvars() : nullptr;
            if (after_lvars != nullptr && static_cast<size_t>(after_idx) < after_lvars->size())
                (*after_lvars)[after_idx].type().print(&got);
        }
    }
    if (got != wanted) {
        save_user_lvar_settings(f_start, had_settings ? saved_settings : lvar_uservec_t());
        invalidate_decompiler_cache(func_addr);
        std::string msg = "cannot set lvar type: Hex-Rays kept '" + std::string(got.c_str()) +
                          "' instead of '" + std::string(wanted.c_str()) + "'";
        if (is_result)
            msg += "; the result variable's type follows the function prototype, "
                   "change the return type with UPDATE funcs SET prototype = ...";
        xsql::set_vtab_error(msg + " (" + ctx + ")");
        return false;
    }
    return true;
}

bool set_lvar_comment_at(ea_t func_addr, int lvar_idx, const char* comment) {
    const std::string ctx = "func=" + format_ea_hex(func_addr) +
                            " idx=" + std::to_string(lvar_idx);
    if (!hexrays_available()) {
        xsql::set_vtab_error("cannot set lvar comment: Hex-Rays decompiler is unavailable (" + ctx + ")");
        return false;
    }

    const ea_t f_start = idasql_func_start(func_addr);
    if (f_start == BADADDR) {
        xsql::set_vtab_error("cannot set lvar comment: function not found (" + ctx + ")");
        return false;
    }
    func_addr = f_start;

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile_for_read(f_start, &hf);
    if (!cfunc) {
        xsql::set_vtab_error("cannot set lvar comment: decompilation failed (" + ctx + ")");
        return false;
    }

    lvars_t* lvars = cfunc->get_lvars();
    if (!lvars || lvar_idx < 0 || static_cast<size_t>(lvar_idx) >= lvars->size()) {
        xsql::set_vtab_error("cannot set lvar comment: lvar index out of range (" + ctx + ")");
        return false;
    }

    lvar_t& lv = (*lvars)[lvar_idx];

    const std::string requested_cmt = comment ? comment : "";
    if (std::string(lv.cmt.c_str()) == requested_cmt) return true;

    lvar_saved_info_t lsi;
    lsi.ll = lv;
    lsi.cmt = requested_cmt.c_str();
    lsi.flags = 0;

    bool ok = modify_user_lvar_info(func_addr, MLI_CMT, lsi);
    if (ok) {
        invalidate_decompiler_cache(func_addr);
    } else {
        xsql::set_vtab_error("cannot set lvar comment: modify_user_lvar_info failed (" + ctx + ")");
    }
    return ok;
}

CachedTableDef<PseudocodeLine> define_pseudocode() {
    return cached_table<PseudocodeLine>("pseudocode")
        .no_shared_cache()
        .rowid([](const PseudocodeLine& r) -> int64_t { return pseudocode_rowid(r); })
        .estimate_rows([]() -> size_t { return get_func_qty() * 20; })
        .cache_builder([](std::vector<PseudocodeLine>& cache) {
            collect_all_pseudocode(cache);
        })
        .row_populator([](PseudocodeLine& row, int argc, xsql::FunctionArg* argv) {
            if (argc > 2) row.func_addr = static_cast<ea_t>(argv[2].as_int64());
            if (argc > 3) row.line_num = argv[3].as_int();
            if (argc > 5) row.ea = argv[5].is_null() ? BADADDR : static_cast<ea_t>(argv[5].as_int64());
            if (argc > 7 && !argv[7].is_null()) {
                const char* p = argv[7].as_c_str();
                row.comment_placement = name_to_itp(p);
            }
        })
        .column_int64("func_addr", [](const PseudocodeLine& r) -> int64_t { return r.func_addr; })
        .column_int("line_num", [](const PseudocodeLine& r) -> int { return r.line_num; })
        .column_text("line", [](const PseudocodeLine& r) -> std::string { return r.text; })
        .column("addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const PseudocodeLine& r) {
            if (r.ea != BADADDR) ctx.result_int64(static_cast<int64_t>(r.ea));
            else ctx.result_null();
        })
        .column_text_nullable_rw("comment",
            [](const PseudocodeLine& r) -> std::optional<std::string> {
                if (r.comment.empty()) return std::nullopt;
                return r.comment;
            },
            [](PseudocodeLine& row, xsql::FunctionArg val) -> bool {
                const char* text = nullptr;
                if (!val.is_null()) {
                    text = val.as_c_str();
                }
                const bool is_clear = (text == nullptr || text[0] == '\0');
                if (row.ea == BADADDR || row.ea == 0) {
                    if (is_clear) {
                        row.comment.clear();
                        return true;
                    }
                    std::ostringstream oss;
                    oss << "cannot write pseudocode comment: selected row is not addressable "
                        << "(func_addr=" << format_ea_hex(row.func_addr)
                        << ", line_num=" << row.line_num
                        << ", ea=" << format_ea_hex(row.ea)
                        << ", line='" << preview_pseudocode_line(row.text) << "')";
                    xsql::set_vtab_error(oss.str());
                    return false;
                }
                bool ok = false;
                if (is_clear) {
                    ok = clear_decompiler_comment_all_placements(row.func_addr, row.ea);
                } else {
                    item_preciser_t previous_placement = ITP_SEMI;
                    const bool placement_changed =
                        find_current_pseudocode_comment_placement(
                            row.func_addr,
                            row.line_num,
                            &previous_placement) &&
                        previous_placement != row.comment_placement;
                    if (placement_changed) {
                        ok = set_decompiler_comment(
                            row.func_addr,
                            row.ea,
                            nullptr,
                            previous_placement);
                        if (!ok) {
                            append_row_context_error(row);
                            return false;
                        }
                    }
                    ok = set_decompiler_comment(row.func_addr, row.ea, text, row.comment_placement);
                }
                if (!ok) {
                    append_row_context_error(row);
                }
                if (ok) {
                    row.comment = text ? text : "";
                }
                return ok;
            })
        .column_text_rw("comment_placement",
            [](const PseudocodeLine& r) -> std::string { return itp_to_name(r.comment_placement); },
            [](PseudocodeLine& row, xsql::FunctionArg val) -> bool {
                if (val.is_null()) return false;
                const char* name = val.as_c_str();
                row.comment_placement = name_to_itp(name);
                return true;
            })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<PseudocodeInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 50.0)
        .filter_eq("addr", [](int64_t ea) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<PseudocodeAtEaIterator>(static_cast<ea_t>(ea));
        }, 20.0, 5.0)
        .filter_eq("line_num", [](int64_t line_num) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<PseudocodeLineNumIterator>(static_cast<int>(line_num));
        }, 200.0, 100.0)
        .build();
}

CachedTableDef<OrphanCommentInfo> define_pseudocode_orphan_comments() {
    return cached_table<OrphanCommentInfo>("pseudocode_orphan_comments")
        .no_shared_cache()
        .rowid([](const OrphanCommentInfo& r) -> int64_t { return orphan_rowid(r); })
        .estimate_rows([]() -> size_t { return get_func_qty() * 3; })
        .cache_builder([](std::vector<OrphanCommentInfo>& rows) {
            collect_all_orphan_comments(rows);
        })
        .row_populator([](OrphanCommentInfo& row, int argc, xsql::FunctionArg* argv) {
            if (argc > 2) row.func_addr = static_cast<ea_t>(argv[2].as_int64());
            if (argc > 3 && !argv[3].is_null()) {
                const char* v = argv[3].as_c_str();
                row.func_name = v ? v : "";
            }
            if (argc > 4) row.ea = static_cast<ea_t>(argv[4].as_int64());
            if (argc > 5 && !argv[5].is_null()) {
                row.comment_placement = name_to_itp(argv[5].as_c_str());
            }
            if (argc > 6 && !argv[6].is_null()) {
                const char* v = argv[6].as_c_str();
                row.orphan_comment = v ? v : "";
            }
        })
        .column_int64("func_addr", [](const OrphanCommentInfo& row) -> int64_t { return row.func_addr; })
        .column_text_nullable("func_name", [](const OrphanCommentInfo& row) -> std::optional<std::string> {
            if (row.func_name.empty()) return std::nullopt;
            return row.func_name;
        })
        .column("addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const OrphanCommentInfo& row) {
            row.ea != BADADDR ? ctx.result_int64(row.ea) : ctx.result_null();
        })
        .column_text("comment_placement", [](const OrphanCommentInfo& row) -> std::string {
            return itp_to_name(row.comment_placement);
        })
        .column_text_rw("orphan_comment",
            [](const OrphanCommentInfo& row) -> std::string { return row.orphan_comment; },
            [](OrphanCommentInfo& row, xsql::FunctionArg val) -> bool {
                const char* text = nullptr;
                if (!val.is_null()) {
                    text = val.as_c_str();
                }
                const bool is_clear = (text == nullptr || text[0] == '\0');
                if (!is_clear) {
                    xsql::set_vtab_error(
                        "orphan comments are delete-only; set orphan_comment = NULL or '' to remove them");
                    return false;
                }

                const bool ok = delete_orphan_comment(row.func_addr, row.ea, row.comment_placement);
                if (ok) {
                    row.orphan_comment.clear();
                }
                return ok;
            })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<OrphanCommentsInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 10.0)
        .filter_eq("addr", [](int64_t ea) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<OrphanCommentsAtEaIterator>(static_cast<ea_t>(ea));
        }, 20.0, 10.0)
        .build();
}

CachedTableDef<OrphanCommentGroupInfo> define_pseudocode_orphan_comment_groups() {
    return cached_table<OrphanCommentGroupInfo>("pseudocode_v_orphan_comment_groups")
        .no_shared_cache()
        .rowid([](const OrphanCommentGroupInfo& r) -> int64_t { return orphan_group_rowid(r); })
        .estimate_rows([]() -> size_t {
            const size_t func_qty = get_func_qty();
            return func_qty > 0 ? (func_qty / 4) + 1 : 1;
        })
        .cache_builder([](std::vector<OrphanCommentGroupInfo>& rows) {
            collect_all_orphan_comment_groups(rows);
        })
        .column_int64("func_addr", [](const OrphanCommentGroupInfo& row) -> int64_t {
            return static_cast<int64_t>(row.func_addr);
        })
        .column_text("func_name", [](const OrphanCommentGroupInfo& row) -> std::string {
            return row.func_name;
        })
        .column_int("orphan_count", [](const OrphanCommentGroupInfo& row) -> int {
            return row.orphan_count;
        })
        .column_text("orphan_comments_json", [](const OrphanCommentGroupInfo& row) -> std::string {
            return row.orphan_comments_json;
        })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<OrphanCommentGroupsInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 5.0, 1.0)
        .build();
}

CachedTableDef<LvarInfo> define_ctree_lvars() {
    return cached_table<LvarInfo>("ctree_lvars")
        .no_shared_cache()
        .rowid([](const LvarInfo& r) -> int64_t { return lvar_rowid(r); })
        .estimate_rows([]() -> size_t { return get_func_qty() * 20; })
        .cache_builder([](std::vector<LvarInfo>& rows) {
            collect_all_lvars(rows);
        })
        .row_populator([](LvarInfo& row, int argc, xsql::FunctionArg* argv) {
            if (argc > 2) row.func_addr = static_cast<ea_t>(argv[2].as_int64());
            if (argc > 3) row.idx = argv[3].as_int();
            if (argc > 4 && !argv[4].is_null()) {
                const char* v = argv[4].as_c_str();
                row.name = v ? v : "";
            }
            if (argc > 5 && !argv[5].is_null()) {
                const char* v = argv[5].as_c_str();
                row.type = v ? v : "";
            }
            if (argc > 6 && !argv[6].is_null()) {
                const char* v = argv[6].as_c_str();
                row.comment = v ? v : "";
            }
        })
        .column_int64("func_addr", [](const LvarInfo& row) -> int64_t { return row.func_addr; })
        .column_int("idx", [](const LvarInfo& row) -> int { return row.idx; })
        .column_text_rw("name",
            [](const LvarInfo& row) -> std::string {
                return row.name;
            },
            [](LvarInfo& row, const char* new_name) -> bool {
                auto r = rename_lvar_at_ex(row.func_addr, row.idx, new_name);
                if (r.success && (r.applied || r.reason == "unchanged")) {
                    row.name = new_name ? new_name : "";
                    if (r.after_idx >= 0) row.idx = r.after_idx;
                    return true;
                }
                xsql::set_vtab_error(
                    "ctree_lvars rename failed: " + r.reason +
                    " (func=" + format_ea_hex(r.func_addr) +
                    " idx=" + std::to_string(r.lvar_idx) + ")");
                return false;
            })
        .column_text_rw("type",
            [](const LvarInfo& row) -> std::string {
                return row.type;
            },
            [](LvarInfo& row, const char* new_type) -> bool {
                bool ok = set_lvar_type_at(row.func_addr, row.idx, new_type);
                if (ok) row.type = new_type ? new_type : "";
                return ok;
            })
        .column_text_rw("comment",
            [](const LvarInfo& row) -> std::string {
                return row.comment;
            },
            [](LvarInfo& row, const char* new_comment) -> bool {
                bool ok = set_lvar_comment_at(row.func_addr, row.idx, new_comment);
                if (ok) row.comment = new_comment ? new_comment : "";
                return ok;
            })
        .column_int("size", [](const LvarInfo& row) -> int { return row.size; })
        .column_int("is_arg", [](const LvarInfo& row) -> int { return row.is_arg ? 1 : 0; })
        .column_int("is_result", [](const LvarInfo& row) -> int { return row.is_result ? 1 : 0; })
        .column_int("is_stk_var", [](const LvarInfo& row) -> int { return row.is_stk_var ? 1 : 0; })
        .column_int("is_reg_var", [](const LvarInfo& row) -> int { return row.is_reg_var ? 1 : 0; })
        .column("stkoff", xsql::ColumnType::Integer,
            [](xsql::FunctionContext& ctx, const LvarInfo& row) {
                row.is_stk_var ? ctx.result_int64(row.stkoff) : ctx.result_null();
            })
        .column_int_nullable("mreg", [](const LvarInfo& row) -> std::optional<int> {
            if (!row.is_reg_var) return std::nullopt;
            return static_cast<int>(row.mreg);
        })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<LvarsInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 10.0)
        .build();
}

CachedTableDef<CtreeLabelInfo> define_ctree_labels() {
    return cached_table<CtreeLabelInfo>("ctree_labels")
        .no_shared_cache()
        .rowid([](const CtreeLabelInfo& row) -> int64_t {
            return pack_ctree_label_rowid(row.func_addr, row.label_num);
        })
        .estimate_rows([]() -> size_t { return get_func_qty() * 8; })
        .cache_builder([](std::vector<CtreeLabelInfo>& rows) {
            collect_all_ctree_labels(rows);
        })
        .row_lookup([](CtreeLabelInfo& row, int64_t rowid) -> bool {
            if (rowid < 0) return false;
            const int64_t hi = rowid >> kCtreeLabelBits;
            if (hi > static_cast<int64_t>(INT_MAX)) return false;
            const int fnum = static_cast<int>(hi);
            const int label_num = static_cast<int>(rowid & kCtreeLabelMask);
            const ea_t f_start = idasql_func_ea_by_num(static_cast<size_t>(fnum));
            if (f_start == BADADDR) return false;
            std::vector<CtreeLabelInfo> rows;
            if (!collect_ctree_labels(rows, f_start)) return false;
            for (const auto& r : rows) {
                if (r.label_num == label_num) {
                    row = r;
                    return true;
                }
            }
            return false;
        })
        .row_populator([](CtreeLabelInfo& row, int argc, xsql::FunctionArg* argv) {
            if (argc > 2) row.func_addr = static_cast<ea_t>(argv[2].as_int64());
            if (argc > 3) row.label_num = argv[3].as_int();
            if (argc > 4 && !argv[4].is_null()) {
                const char* v = argv[4].as_c_str();
                row.name = v ? v : "";
            }
            if (argc > 5) row.item_id = argv[5].as_int();
            if (argc > 6) {
                row.item_ea = argv[6].is_null() ? BADADDR : static_cast<ea_t>(argv[6].as_int64());
            }
            if (argc > 7) row.is_user_defined = argv[7].as_int() != 0;
        })
        .column_int64("func_addr", [](const CtreeLabelInfo& row) -> int64_t { return row.func_addr; })
        .column_int("label_num", [](const CtreeLabelInfo& row) -> int { return row.label_num; })
        .column_text_rw("name",
            [](const CtreeLabelInfo& row) -> std::string {
                return row.name;
            },
            [](CtreeLabelInfo& row, const char* new_name) -> bool {
                const std::string requested = new_name ? new_name : "";
                LabelRenameResult r = rename_label_ex(row.func_addr, row.label_num, new_name);
                if (!r.success || (!r.applied && r.reason != "unchanged")) {
                    xsql::set_vtab_error(
                        "ctree_labels rename failed: " + r.reason +
                        " (func=" +
                        format_ea_hex(row.func_addr) +
                        " label=" + std::to_string(row.label_num) + ")");
                    return false;
                }
                row.name = requested;
                row.is_user_defined = row.name != default_label_name(row.label_num);
                return true;
            })
        .column_int("item_id", [](const CtreeLabelInfo& row) -> int {
            return row.item_id;
        })
        .column("item_addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeLabelInfo& row) {
            if (row.item_ea != BADADDR) ctx.result_int64(static_cast<int64_t>(row.item_ea));
            else ctx.result_null();
        })
        .column_int("is_user_defined", [](const CtreeLabelInfo& row) -> int {
            return row.is_user_defined ? 1 : 0;
        })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<CtreeLabelsInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 10.0, 8.0)
        .build();
}

GeneratorTableDef<CtreeItem> define_ctree() {
    return generator_table<CtreeItem>("ctree")
        .estimate_rows([]() -> size_t {
            return get_func_qty() * 50;
        })
        .generator([]() -> std::unique_ptr<xsql::Generator<CtreeItem>> {
            return std::make_unique<CtreeGenerator>();
        })
        .column_int64("func_addr", [](const CtreeItem& r) -> int64_t { return r.func_addr; })
        .column_int("item_id", [](const CtreeItem& r) -> int { return r.item_id; })
        .column_int("is_expr", [](const CtreeItem& r) -> int { return r.is_expr ? 1 : 0; })
        .column_int("op", [](const CtreeItem& r) -> int { return r.op; })
        .column_text("op_name", [](const CtreeItem& r) -> std::string { return r.op_name; })
        .column("addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.ea != BADADDR ? ctx.result_int64(r.ea) : ctx.result_null();
        })
        .column("parent_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.parent_id >= 0 ? ctx.result_int(r.parent_id) : ctx.result_null();
        })
        .column_int("depth", [](const CtreeItem& r) -> int { return r.depth; })
        .column("x_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.x_id >= 0 ? ctx.result_int(r.x_id) : ctx.result_null();
        })
        .column("y_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.y_id >= 0 ? ctx.result_int(r.y_id) : ctx.result_null();
        })
        .column("z_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.z_id >= 0 ? ctx.result_int(r.z_id) : ctx.result_null();
        })
        .column("cond_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.cond_id >= 0 ? ctx.result_int(r.cond_id) : ctx.result_null();
        })
        .column("then_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.then_id >= 0 ? ctx.result_int(r.then_id) : ctx.result_null();
        })
        .column("else_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.else_id >= 0 ? ctx.result_int(r.else_id) : ctx.result_null();
        })
        .column("body_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.body_id >= 0 ? ctx.result_int(r.body_id) : ctx.result_null();
        })
        .column("init_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.init_id >= 0 ? ctx.result_int(r.init_id) : ctx.result_null();
        })
        .column("step_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.step_id >= 0 ? ctx.result_int(r.step_id) : ctx.result_null();
        })
        .column("var_idx", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.var_idx >= 0 ? ctx.result_int(r.var_idx) : ctx.result_null();
        })
        .column("obj_addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.obj_ea != BADADDR ? ctx.result_int64(r.obj_ea) : ctx.result_null();
        })
        .column("num_value", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.op == cot_num ? ctx.result_int64(r.num_value) : ctx.result_null();
        })
        .column("str_value", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            !r.str_value.empty() ? ctx.result_text(r.str_value.c_str()) : ctx.result_null();
        })
        .column("helper_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            !r.helper_name.empty() ? ctx.result_text(r.helper_name.c_str()) : ctx.result_null();
        })
        .column("member_offset", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            (r.op == cot_memref || r.op == cot_memptr) ? ctx.result_int64(static_cast<int64_t>(r.member_offset)) : ctx.result_null();
        })
        .column("var_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            !r.var_name.empty() ? ctx.result_text(r.var_name.c_str()) : ctx.result_null();
        })
        .column("var_is_stk", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.op == cot_var ? ctx.result_int(r.var_is_stk ? 1 : 0) : ctx.result_null();
        })
        .column("var_is_reg", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.op == cot_var ? ctx.result_int(r.var_is_reg ? 1 : 0) : ctx.result_null();
        })
        .column("var_is_arg", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.op == cot_var ? ctx.result_int(r.var_is_arg ? 1 : 0) : ctx.result_null();
        })
        .column("obj_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            !r.obj_name.empty() ? ctx.result_text(r.obj_name.c_str()) : ctx.result_null();
        })
        .column("label_num", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.label_num >= 0 ? ctx.result_int(r.label_num) : ctx.result_null();
        })
        .column("goto_label_num", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CtreeItem& r) {
            r.goto_label_num >= 0 ? ctx.result_int(r.goto_label_num) : ctx.result_null();
        })
        .filter_eq("func_addr", [](int64_t func_addr) -> std::unique_ptr<xsql::RowIterator> {
            return std::make_unique<CtreeInFuncIterator>(static_cast<ea_t>(func_addr));
        }, 100.0, 100.0)
        .build();
}

GeneratorTableDef<CallArgInfo> define_ctree_call_args() {
    return generator_table<CallArgInfo>("ctree_call_args")
        .estimate_rows([]() -> size_t {
            return get_func_qty() * 20;
        })
        .projection_generator([](uint64_t col_used) -> std::unique_ptr<xsql::Generator<CallArgInfo>> {
            const bool render = (col_used & ((uint64_t{1} << 16) | (uint64_t{1} << 63))) != 0;
            return std::make_unique<CallArgsGenerator>(render);
        })
        .column_int64("func_addr", [](const CallArgInfo& r) -> int64_t { return r.func_addr; })
        .column_int("call_item_id", [](const CallArgInfo& r) -> int { return r.call_item_id; })
        .column("call_addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.call_ea != BADADDR ? ctx.result_int64(r.call_ea) : ctx.result_null();
        })
        .column("call_obj_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            !r.call_obj_name.empty() ? ctx.result_text(r.call_obj_name.c_str()) : ctx.result_null();
        })
        .column("call_helper_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            !r.call_helper_name.empty() ? ctx.result_text(r.call_helper_name.c_str()) : ctx.result_null();
        })
        .column_int("arg_idx", [](const CallArgInfo& r) -> int { return r.arg_idx; })
        .column("arg_item_id", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_item_id >= 0 ? ctx.result_int(r.arg_item_id) : ctx.result_null();
        })
        .column_text("arg_op", [](const CallArgInfo& r) -> std::string { return r.arg_op; })
        .column("arg_var_idx", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_var_idx >= 0 ? ctx.result_int(r.arg_var_idx) : ctx.result_null();
        })
        .column("arg_var_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            !r.arg_var_name.empty() ? ctx.result_text(r.arg_var_name.c_str()) : ctx.result_null();
        })
        .column("arg_var_is_stk", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_var_idx >= 0 ? ctx.result_int(r.arg_var_is_stk ? 1 : 0) : ctx.result_null();
        })
        .column("arg_var_is_arg", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_var_idx >= 0 ? ctx.result_int(r.arg_var_is_arg ? 1 : 0) : ctx.result_null();
        })
        .column("arg_obj_addr", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_obj_ea != BADADDR ? ctx.result_int64(r.arg_obj_ea) : ctx.result_null();
        })
        .column("arg_obj_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            !r.arg_obj_name.empty() ? ctx.result_text(r.arg_obj_name.c_str()) : ctx.result_null();
        })
        .column("arg_num_value", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            r.arg_op == "cot_num" ? ctx.result_int64(r.arg_num_value) : ctx.result_null();
        })
        .column("arg_str_value", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const CallArgInfo& r) {
            !r.arg_str_value.empty() ? ctx.result_text(r.arg_str_value.c_str()) : ctx.result_null();
        })
        .column_text("arg_text", [](const CallArgInfo& r) -> std::string { return r.arg_text; })
        .filter_eq_projection("func_addr", [](int64_t func_addr, uint64_t col_used) -> std::unique_ptr<xsql::RowIterator> {
            const bool render = (col_used & ((uint64_t{1} << 16) | (uint64_t{1} << 63))) != 0;
            return std::make_unique<CallArgsInFuncIterator>(static_cast<ea_t>(func_addr), render);
        }, 100.0, 100.0)
        .build();
}

bool register_ctree_views(xsql::Database& db) {

    const char* v_calls = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_calls AS
        SELECT
            c.func_addr, c.item_id, c.addr,
            x.op_name AS callee_op,
            NULLIF(x.obj_addr, 0) AS callee_addr,
            x.obj_name AS callee_name,
            x.helper_name,
            (SELECT COUNT(*) FROM ctree_call_args a
             WHERE a.func_addr = c.func_addr AND a.call_item_id = c.item_id) AS arg_count
        FROM ctree c
        LEFT JOIN ctree x ON x.func_addr = c.func_addr AND x.item_id = c.x_id
        WHERE c.op_name = 'cot_call'
    )";
    db.exec(v_calls);

    const char* v_indirect_calls = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_indirect_calls AS
        SELECT
            c.func_addr,
            c.item_id AS call_item_id,
            c.addr AS call_addr,
            x.item_id AS target_item_id,
            x.op_name AS target_op,
            x.var_idx AS target_var_idx,
            x.var_name AS target_var_name,
            x.obj_name AS call_obj_name,
            x.helper_name AS call_helper_name,
            (SELECT COUNT(*) FROM ctree_call_args a
             WHERE a.func_addr = c.func_addr AND a.call_item_id = c.item_id) AS arg_count
        FROM ctree c
        LEFT JOIN ctree x ON x.func_addr = c.func_addr AND x.item_id = c.x_id
        WHERE c.op_name = 'cot_call'
          AND COALESCE(x.op_name, '') NOT IN ('cot_obj', 'cot_helper')
    )";
    db.exec(v_indirect_calls);

    const char* v_loops = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_loops AS
        SELECT * FROM ctree
        WHERE op_name IN ('cit_for', 'cit_while', 'cit_do')
    )";
    db.exec(v_loops);

    const char* v_ifs = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_ifs AS
        SELECT * FROM ctree WHERE op_name = 'cit_if'
    )";
    db.exec(v_ifs);

    const char* v_signed = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_signed_ops AS
        SELECT * FROM ctree WHERE op_name IN (
            'cot_sge', 'cot_sle', 'cot_sgt', 'cot_slt',
            'cot_sshr', 'cot_sdiv', 'cot_smod',
            'cot_asgsshr', 'cot_asgsdiv', 'cot_asgsmod'
        )
    )";
    db.exec(v_signed);

    const char* v_cmp = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_comparisons AS
        SELECT
            c.func_addr, c.item_id, c.addr, c.op_name,
            lhs.op_name AS lhs_op, lhs.var_idx AS lhs_var_idx, lhs.num_value AS lhs_num,
            rhs.op_name AS rhs_op, rhs.var_idx AS rhs_var_idx, rhs.num_value AS rhs_num
        FROM ctree c
        LEFT JOIN ctree lhs ON lhs.func_addr = c.func_addr AND lhs.item_id = c.x_id
        LEFT JOIN ctree rhs ON rhs.func_addr = c.func_addr AND rhs.item_id = c.y_id
        WHERE c.op_name IN (
            'cot_eq', 'cot_ne',
            'cot_sge', 'cot_uge', 'cot_sle', 'cot_ule',
            'cot_sgt', 'cot_ugt', 'cot_slt', 'cot_ult'
        )
    )";
    db.exec(v_cmp);

    const char* v_asg = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_assignments AS
        SELECT
            c.func_addr, c.item_id, c.addr, c.op_name,
            lhs.op_name AS lhs_op, lhs.var_idx AS lhs_var_idx,
            lhs.var_is_stk AS lhs_is_stk, lhs.obj_addr AS lhs_obj,
            rhs.op_name AS rhs_op, rhs.var_idx AS rhs_var_idx, rhs.num_value AS rhs_num
        FROM ctree c
        LEFT JOIN ctree lhs ON lhs.func_addr = c.func_addr AND lhs.item_id = c.x_id
        LEFT JOIN ctree rhs ON rhs.func_addr = c.func_addr AND rhs.item_id = c.y_id
        WHERE c.op_name LIKE 'cot_asg%'
    )";
    db.exec(v_asg);

    const char* v_deref = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_derefs AS
        SELECT
            c.func_addr, c.item_id, c.addr,
            x.op_name AS ptr_op, x.var_idx AS ptr_var_idx,
            x.var_is_stk AS ptr_is_stk, x.var_is_arg AS ptr_is_arg
        FROM ctree c
        LEFT JOIN ctree x ON x.func_addr = c.func_addr AND x.item_id = c.x_id
        WHERE c.op_name IN ('cot_ptr', 'cot_memptr')
    )";
    db.exec(v_deref);

    const char* v_calls_in_loops = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_calls_in_loops AS
        WITH RECURSIVE loop_contents(func_addr, item_id, loop_id, loop_op, depth) AS (
            SELECT func_addr, item_id, item_id, op_name, 0
            FROM ctree
            WHERE op_name IN ('cit_for', 'cit_while', 'cit_do')
            UNION ALL
            SELECT c.func_addr, c.item_id, lc.loop_id, lc.loop_op, lc.depth + 1
            FROM ctree c
            JOIN loop_contents lc ON c.func_addr = lc.func_addr AND c.parent_id = lc.item_id
            WHERE lc.depth < 50
        )
        SELECT DISTINCT
            c.func_addr, c.item_id, c.addr, c.depth AS call_depth,
            lc.loop_id, lc.loop_op,
            NULLIF(x.obj_addr, 0) AS callee_addr, x.obj_name AS callee_name, x.helper_name
        FROM loop_contents lc
        JOIN ctree c ON c.func_addr = lc.func_addr AND c.item_id = lc.item_id
        LEFT JOIN ctree x ON x.func_addr = c.func_addr AND x.item_id = c.x_id
        WHERE c.op_name = 'cot_call'
    )";
    db.exec(v_calls_in_loops);

    const char* v_calls_in_ifs = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_calls_in_ifs AS
        WITH RECURSIVE if_contents(func_addr, item_id, if_id, branch, depth) AS (
            SELECT c.func_addr, c.item_id, p.item_id, 'then', 0
            FROM ctree c
            JOIN ctree p ON c.func_addr = p.func_addr AND c.item_id = p.then_id
            WHERE p.op_name = 'cit_if'
            UNION ALL
            SELECT c.func_addr, c.item_id, p.item_id, 'else', 0
            FROM ctree c
            JOIN ctree p ON c.func_addr = p.func_addr AND c.item_id = p.else_id
            WHERE p.op_name = 'cit_if'
            UNION ALL
            SELECT c.func_addr, c.item_id, ic.if_id, ic.branch, ic.depth + 1
            FROM ctree c
            JOIN if_contents ic ON c.func_addr = ic.func_addr AND c.parent_id = ic.item_id
            WHERE ic.depth < 50
        )
        SELECT DISTINCT
            c.func_addr, c.item_id, c.addr, c.depth AS call_depth,
            ic.if_id, ic.branch,
            NULLIF(x.obj_addr, 0) AS callee_addr, x.obj_name AS callee_name, x.helper_name
        FROM if_contents ic
        JOIN ctree c ON c.func_addr = ic.func_addr AND c.item_id = ic.item_id
        LEFT JOIN ctree x ON x.func_addr = c.func_addr AND x.item_id = c.x_id
        WHERE c.op_name = 'cot_call'
    )";
    db.exec(v_calls_in_ifs);

    const char* v_leaf_funcs = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_leaf_funcs AS
        SELECT f.addr, f.name
        FROM funcs f
        WHERE
            -- Only consider functions that Hex-Rays can decompile (avoid false "leaf" results
            -- when decompilation fails and the ctree tables return empty rows).
            EXISTS (
                SELECT 1 FROM ctree t
                WHERE t.func_addr = f.addr
                LIMIT 1
            )
            AND NOT EXISTS (
                SELECT 1 FROM ctree_v_calls c
                WHERE c.func_addr = f.addr AND c.callee_addr IS NOT NULL
                LIMIT 1
            )
    )";
    db.exec(v_leaf_funcs);

    const char* v_call_chains = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_call_chains AS
        WITH RECURSIVE call_chain(root_func, current_func, depth) AS (
            SELECT func_addr, callee_addr, 1
            FROM ctree_v_calls
            WHERE callee_addr IS NOT NULL
            UNION ALL
            SELECT cc.root_func, c.callee_addr, cc.depth + 1
            FROM call_chain cc
            JOIN ctree_v_calls c ON c.func_addr = cc.current_func
            WHERE cc.depth < 10 AND c.callee_addr IS NOT NULL
        )
        SELECT root_func, current_func, depth FROM call_chain
    )";
    db.exec(v_call_chains);

    const char* v_returns = R"(
        CREATE VIEW IF NOT EXISTS ctree_v_returns AS
        SELECT
            ret.func_addr,
            ret.item_id,
            ret.addr,
            val.op_name AS return_op,
            val.item_id AS return_item_id,
            -- Numeric return (cot_num)
            CASE WHEN val.op_name = 'cot_num' THEN val.num_value ELSE NULL END AS return_num,
            -- String return (cot_str)
            CASE WHEN val.op_name = 'cot_str' THEN val.str_value ELSE NULL END AS return_str,
            -- Variable return (cot_var)
            CASE WHEN val.op_name = 'cot_var' THEN val.var_name ELSE NULL END AS return_var,
            CASE WHEN val.op_name = 'cot_var' THEN val.var_idx ELSE NULL END AS return_var_idx,
            CASE WHEN val.op_name = 'cot_var' THEN val.var_is_arg ELSE NULL END AS returns_arg,
            CASE WHEN val.op_name = 'cot_var' THEN val.var_is_stk ELSE NULL END AS returns_stk_var,
            -- Object/symbol return (cot_obj)
            CASE WHEN val.op_name = 'cot_obj' THEN val.obj_name ELSE NULL END AS return_obj,
            CASE WHEN val.op_name = 'cot_obj' THEN val.obj_addr ELSE NULL END AS return_obj_addr,
            -- Call result return (cot_call) - returning result of another call
            CASE WHEN val.op_name = 'cot_call' THEN 1 ELSE 0 END AS returns_call_result
        FROM ctree ret
        LEFT JOIN ctree val ON val.func_addr = ret.func_addr AND val.item_id = ret.x_id
        WHERE ret.op_name = 'cit_return'
    )";
    db.exec(v_returns);

    return true;
}

DecompilerRegistry::DecompilerRegistry()
    : pseudocode(define_pseudocode())
    , pseudocode_orphan_comments(define_pseudocode_orphan_comments())
    , pseudocode_orphan_comment_groups(define_pseudocode_orphan_comment_groups())
    , ctree_lvars(define_ctree_lvars())
    , ctree_labels(define_ctree_labels())
    , decompiler_splits(define_decompiler_splits())
    , ctree(define_ctree())
    , ctree_call_args(define_ctree_call_args())
    , microcode(define_microcode())
    , microcode_operands(define_microcode_operands())
{}

void DecompilerRegistry::register_all(xsql::Database& db) {
    if (!init_hexrays()) {
        return;
    }

    db.register_cached_table("pseudocode", &pseudocode);
    db.create_table("pseudocode", "pseudocode");

    db.register_cached_table("pseudocode_orphan_comments", &pseudocode_orphan_comments);
    db.create_table("pseudocode_orphan_comments", "pseudocode_orphan_comments");

    db.register_cached_table("pseudocode_orphan_comment_groups", &pseudocode_orphan_comment_groups);
    db.create_table("pseudocode_v_orphan_comment_groups", "pseudocode_orphan_comment_groups");

    db.register_cached_table("ctree_lvars", &ctree_lvars);
    db.create_table("ctree_lvars", "ctree_lvars");

    db.register_cached_table("ctree_labels", &ctree_labels);
    db.create_table("ctree_labels", "ctree_labels");

    db.register_cached_table("decompiler_splits", &decompiler_splits);
    db.create_table("decompiler_splits", "decompiler_splits");

    db.register_generator_table("ctree", &ctree);
    db.create_table("ctree", "ctree");

    db.register_generator_table("ctree_call_args", &ctree_call_args);
    db.create_table("ctree_call_args", "ctree_call_args");

    db.register_generator_table("microcode", &microcode);
    db.create_table("microcode", "microcode");

    db.register_generator_table("microcode_operands", &microcode_operands);
    db.create_table("microcode_operands", "microcode_operands");

    register_ctree_views(db);
    register_microcode_views(db);
}

}
}
