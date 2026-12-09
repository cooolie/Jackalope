/*
Copyright 2020 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https ://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#define _CRT_SECURE_NO_WARNINGS

#include "litecov.h"

#include "common.h"

ModuleCovData::ModuleCovData() { ClearInstrumentationData(); }

// does not clear collected coverage and ignore coverage
void ModuleCovData::ClearInstrumentationData() {
  coverage_buffer_remote = NULL;
  coverage_buffer_local = NULL;
  coverage_buffer_shm_handle = NULL;
  coverage_buffer_size = 0;
  coverage_buffer_next = 0;
  writable_size = 0;
  has_remote_coverage = false;
  buf_to_coverage.clear();
  local_cov_buf.clear();
  coverage_to_inst.clear();
  ClearCmpCoverageData();
}

void LiteCov::Init(int argc, char **argv) {
  TinyInst::Init(argc, argv);

  coverage_type = COVTYPE_BB;
  char *option = GetOption("-covtype", argc, argv);
  if (option) {
    if (strcmp(option, "bb") == 0)
      coverage_type = COVTYPE_BB;
    else if (strcmp(option, "edge") == 0)
      coverage_type = COVTYPE_EDGE;
    else
      FATAL("Unknown coverage type");
  }

  compare_coverage = GetBinaryOption("-cmp_coverage", argc, argv, false);

  for (ModuleInfo *module : instrumented_modules) {
    module->client_data = new ModuleCovData();
  }
}

void LiteCov::OnModuleInstrumented(ModuleInfo *module) {
  TinyInst::OnModuleInstrumented(module);

  if(!module->client_data) {
    module->client_data = new ModuleCovData();
  }
  
  ModuleCovData *data = (ModuleCovData *)module->client_data;

  if (data->coverage_buffer_local || data->coverage_buffer_shm_handle) {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    RemoteFreeShared(data->coverage_buffer_local, data->coverage_buffer_shm_handle, NULL, data->coverage_buffer_size);
#endif
  }
  data->ClearInstrumentationData();

  data->coverage_buffer_size = COVERAGE_SIZE;

  if (!data->coverage_buffer_size) {
    data->coverage_buffer_size = module->code_size;
  }

  // map as readonly initially
  // this causes an exception the first time coverage is written to the buffer
  // this enables us to quickly determine if we had new coverage or not
#if (defined(WIN32) || defined(_WIN32) || defined(__WIN32)) && !defined(ARM64)
  void *local_buf = NULL;
  void *shm_handle = NULL;
  data->coverage_buffer_remote = (unsigned char *)RemoteAllocateSharedNear(
      (uint64_t)module->instrumented_code_remote,
      (uint64_t)module->instrumented_code_remote + module->instrumented_code_size,
      data->coverage_buffer_size, READONLY, &local_buf, &shm_handle);
  if (data->coverage_buffer_remote) {
    data->coverage_buffer_local = (unsigned char *)local_buf;
    data->coverage_buffer_shm_handle = shm_handle;
  }
#endif
  if (!data->coverage_buffer_remote) {
  data->coverage_buffer_remote =
#ifdef ARM64
    (unsigned char *)RemoteAllocate(data->coverage_buffer_size, READONLY, true);
#else
    (unsigned char *)RemoteAllocateNear(
      (uint64_t)module->instrumented_code_remote,
      (uint64_t)module->instrumented_code_remote +
          module->instrumented_code_size,
      data->coverage_buffer_size, READONLY, true);
#endif
  }

  if (!data->coverage_buffer_remote) {
    FATAL("Could not allocate coverage buffer");
  }
}

void LiteCov::OnModuleUninstrumented(ModuleInfo *module) {
  TinyInst::OnModuleUninstrumented(module);

  ModuleCovData *data = (ModuleCovData *)module->client_data;

  CollectCoverage(data);

  if (data->coverage_buffer_local || data->coverage_buffer_shm_handle) {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    RemoteFreeShared(data->coverage_buffer_local, data->coverage_buffer_shm_handle,
                     IsTargetAlive() ? data->coverage_buffer_remote : NULL,
                     data->coverage_buffer_size);
#endif
    data->coverage_buffer_local = NULL;
    data->coverage_buffer_shm_handle = NULL;
    data->coverage_buffer_remote = NULL;
  } else if (data->coverage_buffer_remote && IsTargetAlive()) {
    RemoteFree(data->coverage_buffer_remote, data->coverage_buffer_size);
    data->coverage_buffer_remote = NULL;
  }

  data->ClearInstrumentationData();
}

// just replaces the inserted instructions with NOPs
void LiteCov::ClearCoverageInstrumentation(ModuleInfo *module,
                                           uint64_t coverage_code) {
  ModuleCovData *data = (ModuleCovData *)module->client_data;

  auto iter = data->coverage_to_inst.find(coverage_code);
  if (iter == data->coverage_to_inst.end()) {
    if (compare_coverage) {
      ClearCmpCoverageInstrumentation(module, coverage_code);
    }
    return;
  }

  size_t code_offset = iter->second;

  NopCovInstructions(module, code_offset);

  data->coverage_to_inst.erase(iter);
}

uint64_t LiteCov::GetCmpCode(size_t bb_offset, size_t cmp_offset,
                             int bits_match) {
  // cmp code consists of bb offset in the highest 32 bits
  // cmp instruction offset (from bb start) in the next 24 bits
  // and bits to match in the lowest 8 bits
  uint64_t code = (((uint64_t)bb_offset << 32) +
                   ((cmp_offset << 8) & 0xFFFFFFFFUL) + bits_match);
  // it also has the highest bit set
  code |= 0x8000000000000000ULL;
  return code;
}

bool LiteCov::IsCmpCoverageCode(uint64_t code) {
  return (code & 0x8000000000000000ULL);
}

void LiteCov::EmitCoverageInstrumentation(ModuleInfo *module,
                                          uint64_t coverage_code) {
  ModuleCovData *data = (ModuleCovData *)module->client_data;

  // don't instrument if we are ignoring this bit of coverage
  if (data->ignore_coverage.find(coverage_code) != data->ignore_coverage.end())
    return;

  if (data->coverage_buffer_next == data->coverage_buffer_size) {
    WARN("Coverage buffer full\n");
    return;
  }

  if (data->coverage_to_inst.find(coverage_code) !=
      data->coverage_to_inst.end()) {
    WARN("Edge %llx already exists", coverage_code);
    return;
  }

  if (data->buf_to_coverage.size() <= data->coverage_buffer_next) {
    data->buf_to_coverage.resize(data->coverage_buffer_next + 1, UINT64_MAX);
  }
  data->buf_to_coverage[data->coverage_buffer_next] = coverage_code;
  data->coverage_to_inst[coverage_code] = module->instrumented_code_allocated;

  size_t bit_address =
      (size_t)data->coverage_buffer_remote + data->coverage_buffer_next;
  size_t mov_address = GetCurrentInstrumentedAddress(module);
  data->coverage_buffer_next++;

  EmitCoverageInstrumentation(module, bit_address, mov_address);
}

void LiteCov::InstrumentBasicBlock(ModuleInfo *module, size_t bb_address) {
  if (coverage_type != COVTYPE_BB) return;

  uint64_t coverage_code = GetBBCode(module, bb_address);

  EmitCoverageInstrumentation(module, coverage_code);
}

void LiteCov::InstrumentEdge(ModuleInfo *previous_module,
                             ModuleInfo *next_module, size_t previous_address,
                             size_t next_address) {
  if (coverage_type != COVTYPE_EDGE) return;

  // don't do anything on cross-module edges
  if (previous_module != next_module) return;
  uint64_t coverage_code =
      GetEdgeCode(previous_module, previous_address, next_address);

  EmitCoverageInstrumentation(previous_module, coverage_code);
}

// basic block code is just offset from the start of the module
uint64_t LiteCov::GetBBCode(ModuleInfo *module, size_t bb_address) {
  return ((uint64_t)bb_address - (uint64_t)module->min_address);
}

// edge code has previous offset in higher 32 bits
// and next offset in the lower 32 bits
// note that source address can be 0 if we don't know it
// (module entries, indirect jumps using global jumptable)
uint64_t LiteCov::GetEdgeCode(ModuleInfo *module, size_t edge_address1,
                              size_t edge_address2) {
  uint64_t offset1 = 0;
  if (edge_address1)
    offset1 = ((uint64_t)edge_address1 - (uint64_t)module->min_address);
  uint64_t offset2 = 0;
  if (edge_address2)
    offset2 = ((uint64_t)edge_address2 - (uint64_t)module->min_address);

  return ((offset1 << 32) + (offset2 & 0xFFFFFFFF));
}

void LiteCov::OnModuleEntered(ModuleInfo *module, size_t entry_address) {
  if (coverage_type == COVTYPE_BB) return;

  // if we are in edge coverage mode, record module entries as edges
  // we don't know the source address (it's in another module)
  // so treat it as zero
  ModuleCovData *data = (ModuleCovData *)module->client_data;
  uint64_t coverage_code = GetEdgeCode(module, 0, entry_address);
  if (data->ignore_coverage.count(coverage_code) != 0) return;
  data->collected_coverage.push_back(coverage_code);
  any_collected_coverage = true;
}

// checks if address is in any of our remote coverage buffers
ModuleCovData *LiteCov::GetDataByRemoteAddress(size_t address) {
  for (ModuleInfo *module : instrumented_modules) {
    ModuleCovData *data = (ModuleCovData *)module->client_data;
    if (!data->coverage_buffer_remote) continue;
    if ((address >= (size_t)data->coverage_buffer_remote) &&
        (address <
         ((size_t)data->coverage_buffer_remote + data->coverage_buffer_size))) {
      return data;
    }
  }
  return NULL;
}

// catches writing to the coverage buffer for the first time
void LiteCov::HandleBufferWriteException(ModuleCovData *data, size_t access_address) {
  size_t need = data->coverage_buffer_next;
  if (access_address >= (size_t)data->coverage_buffer_remote) {
    size_t acc_end = access_address - (size_t)data->coverage_buffer_remote + 1;
    if (acc_end > need) need = acc_end;
  }
  if (need == 0) need = 1;
  size_t aligned = (need + 4095) & ~(size_t)4095;
  if (aligned > data->coverage_buffer_size) aligned = data->coverage_buffer_size;
  if (aligned > data->writable_size) {
    size_t delta_off = data->writable_size;
    RemoteProtect(data->coverage_buffer_remote + delta_off,
                  aligned - delta_off, READWRITE);
    data->writable_size = aligned;
  } else {
    RemoteProtect(data->coverage_buffer_remote, aligned, READWRITE);
    data->writable_size = aligned;
  }

  data->has_remote_coverage = true;
  any_remote_coverage = true;
}

bool LiteCov::OnException(Exception *exception_record) {
  if ((exception_record->type == ACCESS_VIOLATION) &&
      (exception_record->maybe_write_violation)) {
    ModuleCovData *data =
        GetDataByRemoteAddress((size_t)exception_record->access_address);
    if (data) {
      HandleBufferWriteException(data, (size_t)exception_record->access_address);
      return true;
    }
  }

  return TinyInst::OnException(exception_record);
}

void LiteCov::ClearRemoteBuffer(ModuleCovData *data) {
  if (!IsTargetAlive()) return;
  if (!data->coverage_buffer_remote) return;
  if (!data->has_remote_coverage) return;
  size_t prot_size = data->writable_size ? data->writable_size : data->coverage_buffer_size;
  if (data->coverage_buffer_next == 0) {
    RemoteProtect(data->coverage_buffer_remote, prot_size, READONLY);
    data->writable_size = 0;
    data->has_remote_coverage = false;
    return;
  }

  if (data->coverage_buffer_local) {
    memset(data->coverage_buffer_local, 0, data->coverage_buffer_next);
  } else {
    data->local_cov_buf.assign(data->coverage_buffer_next, 0);
    RemoteWrite(data->coverage_buffer_remote, data->local_cov_buf.data(), data->coverage_buffer_next);
  }

  RemoteProtect(data->coverage_buffer_remote, prot_size, READONLY);

  data->writable_size = 0;
  data->has_remote_coverage = false;
}

void LiteCov::ClearCoverage(ModuleCovData *data) {
  data->collected_coverage.clear();
  ClearRemoteBuffer(data);
}

void LiteCov::ClearCoverage() {
  if (!any_remote_coverage && !any_collected_coverage) return;
  for (ModuleInfo *module : instrumented_modules) {
    ModuleCovData *data = (ModuleCovData *)module->client_data;
    ClearCoverage(data);
  }
  any_remote_coverage = false;
  any_collected_coverage = false;
}

// fetches and decodes coverage from the remote buffer
void LiteCov::CollectCoverage(ModuleCovData *data) {
  if (!data->has_remote_coverage) return;
  if (data->coverage_buffer_next == 0) {
    data->has_remote_coverage = false;
    return;
  }

  size_t len = data->coverage_buffer_next;
  unsigned char *buf = NULL;
  bool is_shared = (data->coverage_buffer_local != NULL);
  if (is_shared) {
    buf = data->coverage_buffer_local;
  } else {
    if (data->local_cov_buf.size() < len) {
      data->local_cov_buf.resize(len);
    }
    buf = data->local_cov_buf.data();
    RemoteRead(data->coverage_buffer_remote, buf, len);
  }

  size_t first_nz = len;
  size_t last_nz = 0;
  size_t i = 0;
  while (i + 8 <= len) {
    uint64_t word;
    memcpy(&word, buf + i, 8);
    if (word == 0) {
      i += 8;
      continue;
    }
    if (is_shared) {
      uint64_t zero = 0;
      memcpy(buf + i, &zero, 8);
    }
    for (size_t j = 0; j < 8; j++) {
      size_t idx = i + j;
      unsigned char val = (unsigned char)((word >> (j * 8)) & 0xFF);
      if (!val) continue;
      if (idx < first_nz) first_nz = idx;
      last_nz = idx;
      if (!is_shared) buf[idx] = 0;
      uint64_t code = (idx < data->buf_to_coverage.size()) ? data->buf_to_coverage[idx] : UINT64_MAX;
      if (code == UINT64_MAX) {
        if (compare_coverage) {
          CollectCmpCoverage(data, idx, val);
        }
      } else {
        data->collected_coverage.push_back(code);
        any_collected_coverage = true;
      }
    }
    i += 8;
  }
  for (; i < len; i++) {
    unsigned char val = buf[i];
    if (!val) continue;
    if (i < first_nz) first_nz = i;
    last_nz = i;
    buf[i] = 0;
    uint64_t code = (i < data->buf_to_coverage.size()) ? data->buf_to_coverage[i] : UINT64_MAX;
    if (code == UINT64_MAX) {
      if (compare_coverage) {
        CollectCmpCoverage(data, i, val);
      }
    } else {
      data->collected_coverage.push_back(code);
      any_collected_coverage = true;
    }
  }

  if (IsTargetAlive() && data->coverage_buffer_remote) {
    if (!is_shared && first_nz <= last_nz) {
      RemoteWrite(data->coverage_buffer_remote + first_nz, buf + first_nz, last_nz - first_nz + 1);
    }
    size_t prot_size = data->writable_size ? data->writable_size : data->coverage_buffer_size;
    RemoteProtect(data->coverage_buffer_remote, prot_size, READONLY);
  }
  data->writable_size = 0;
  data->has_remote_coverage = false;
}

void LiteCov::CollectCoverage() {
  if (!any_remote_coverage) return;
  for (ModuleInfo *module : instrumented_modules) {
    ModuleCovData *data = (ModuleCovData *)module->client_data;
    CollectCoverage(data);
  }
  any_remote_coverage = false;
}

void LiteCov::GetCoverage(Coverage &coverage, bool clear_coverage) {
  if (!any_remote_coverage && !any_collected_coverage) return;
  CollectCoverage();
  for (ModuleInfo *module : instrumented_modules) {
    ModuleCovData *data = (ModuleCovData *)module->client_data;

    if (data->collected_coverage.empty()) continue;

    std::sort(data->collected_coverage.begin(), data->collected_coverage.end());
    data->collected_coverage.erase(
        std::unique(data->collected_coverage.begin(), data->collected_coverage.end()),
        data->collected_coverage.end());

    // check if that module is already in the coverage list
    // (if the client calls with non-empty initial coverage)
    ModuleCoverage *module_coverage =
        GetModuleCoverage(coverage, module->module_name);
    if (module_coverage) {
      module_coverage->offsets.insert(data->collected_coverage.begin(),
                                      data->collected_coverage.end());
    } else {
      OffsetSet os;
      if (clear_coverage) {
        os.assign_sorted_unique(std::move(data->collected_coverage));
      } else {
        os.insert(data->collected_coverage.begin(), data->collected_coverage.end());
      }
      coverage.push_back(ModuleCoverage(module->module_name, std::move(os)));
    }
  }
  if (clear_coverage) ClearCoverage();
}

// sets (new) coverage to ignore
void LiteCov::IgnoreCoverage(Coverage &coverage) {
  for (const ModuleCoverage &mod_cov : coverage) {
    ModuleInfo *module = GetModuleByName(mod_cov.module_name.c_str());
    if (!module) continue;
    ModuleCovData *data = (ModuleCovData *)module->client_data;

    // remember the offsets so they don't get instrumented later
    data->ignore_coverage.insert(mod_cov.offsets.begin(),
                                 mod_cov.offsets.end());
    if (!module->instrumented) continue;

    // if we already have instrumentation in place for some of the offsets
    // remove it here
    defer_commit = true;
    deferred_commits.clear();
    for (const uint64_t code_off : mod_cov.offsets) {
      ClearCoverageInstrumentation(module, code_off);
    }
    defer_commit = false;
    FlushDeferredCommits(module);
  }
}

// quickly checks if we have new coverage
bool LiteCov::HasNewCoverage() {
  if (!any_remote_coverage && !any_collected_coverage) return false;
  for (ModuleInfo *module : instrumented_modules) {
    ModuleCovData *data = (ModuleCovData *)module->client_data;
    if (!data->collected_coverage.empty()) return true;
    if (data->has_remote_coverage) return true;
  }
  return false;
}

void LiteCov::OnProcessExit() {
  CollectCoverage();
  TinyInst::OnProcessExit();
}

void ModuleCovData::ClearCmpCoverageData() {
  for (auto &[buffer_offset, cmp_record] : buf_to_cmp) {
    delete cmp_record;
  }
  buf_to_cmp.clear();
  coverage_to_cmp.clear();
}

void LiteCov::ClearCmpCoverageInstrumentation(ModuleInfo *module,
                                              uint64_t coverage_code) {
  if (!IsCmpCoverageCode(coverage_code)) return;

  ModuleCovData *data = (ModuleCovData *)module->client_data;

  int matched_width = coverage_code & 0xFF;
  coverage_code -= matched_width;

  auto iter = data->coverage_to_cmp.find(coverage_code);
  if (iter == data->coverage_to_cmp.end()) return;

  CmpCoverageRecord *cmp_record = iter->second;

  if (cmp_record->ignored) return;

  NopCmpCovInstructions(module, *cmp_record, matched_width);
}

void LiteCov::CollectCmpCoverage(ModuleCovData *data, size_t buffer_offset,
                                 char buffer_value) {
  auto iter = data->buf_to_cmp.find(buffer_offset);
  if (iter == data->buf_to_cmp.end()) return;

  CmpCoverageRecord *cmp_record = iter->second;

  if (cmp_record->ignored) return;

  if (buffer_value < cmp_record->match_width) return;

  for (int match = cmp_record->match_width; match <= buffer_value; match += 8) {
    // full match, no need to record it
    if (match == cmp_record->width) break;
    uint64_t coverage_code =
        GetCmpCode(cmp_record->bb_offset, cmp_record->cmp_offset, match);
    data->collected_coverage.push_back(coverage_code);
    any_collected_coverage = true;
  }
}
