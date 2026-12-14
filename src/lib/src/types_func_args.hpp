// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include "types_common.hpp"
#include "type_facts.hpp"

namespace idasql {
namespace types {

struct FuncArgEntry {
  uint32_t type_ordinal;
  std::string type_name;
  int arg_index;
  std::string arg_name;
  std::string arg_type;
  std::string calling_conv;
  type_facts::TypeFacts facts;
};

const char *get_calling_convention_name(cm_t cc);
void collect_func_args(std::vector<FuncArgEntry> &rows);

class FuncArgsInTypeIterator : public xsql::RowIterator {
  uint32_t type_ordinal_;
  std::string type_name_;
  func_type_data_t fi_;
  FuncArgEntry current_{};
  int idx_ = -2;
  bool valid_ = false;
  bool has_data_ = false;

public:
  explicit FuncArgsInTypeIterator(uint32_t ordinal);
  bool next() override;
  bool eof() const override;
  void column(xsql::FunctionContext &ctx, int col) override;
  int64_t rowid() const override;
};

CachedTableDef<FuncArgEntry> define_types_func_args();

}
}
