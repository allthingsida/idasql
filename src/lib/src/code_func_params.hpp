// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include "core_common.hpp"
#include "type_facts.hpp"

namespace idasql::code {

struct FuncParamRow {
    ea_t func_addr = BADADDR;
    size_t param_index = 0;
    std::string param_name;
    std::string param_type;
    type_facts::TypeFacts facts;
};

class FuncParamsInFuncIterator : public xsql::RowIterator {
    std::vector<FuncParamRow> rows_;
    size_t index_ = 0;
    bool started_ = false;
public:
    explicit FuncParamsInFuncIterator(ea_t func_addr);
    bool next() override;
    bool eof() const override;
    void column(xsql::FunctionContext& ctx, int col) override;
    int64_t rowid() const override;
};

CachedTableDef<FuncParamRow> define_func_params();

}
