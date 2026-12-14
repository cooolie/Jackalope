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

#ifndef TINYINST_H
#define TINYINST_H

#include <list>
#include <set>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <utility>

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  #include "Windows/debugger.h"
#elif __APPLE__
  #include "macOS/debugger.h"
#else
  #include "Linux/debugger.h"
#endif

#include "common.h"
#include "assembler.h"
#include "instruction.h"
#include "unwind.h"

class Hook;

#if defined(_WIN64)

#include "Windows/winunwind.h"

#elif __APPLE__

#include "macOS/unwindmacos.h"
class UnwindGeneratorMacOS;

#endif

// must be a power of two
#define JUMPTABLE_SIZE 0x8000

// we will allocate
// original_code_size * CODE_SIZE_MULTIPLIER +
// JUMPTABLE_SIZE * child_ptr_size
// for instrumented code
#ifdef ARM64
#define CODE_SIZE_MULTIPLIER 8
#else
#define CODE_SIZE_MULTIPLIER 4
#endif

typedef struct xed_decoded_inst_s xed_decoded_inst_t;

class ModuleInfo;


enum InstructionResult {
  INST_HANDLED,
  INST_NOTHANDLED,
  INST_STOPBB
};

class TinyInst : public Debugger {
public:
  virtual void Init(int argc, char **argv) override;

  void EnableInstrumentation() {
    instrumentation_disabled = false;
  }

  void DisableInstrumentation() {
    instrumentation_disabled = true;
  }

  bool ConsumeInstrumentationRecovery() {
    bool v = instrumentation_recovered_on_crash;
    instrumentation_recovered_on_crash = false;
    return v;
  }

  bool NotifyFlakyCrash();

protected:

  enum IndirectInstrumentation {
    II_NONE,
    II_GLOBAL,
    II_LOCAL,
    II_AUTO
  };

  enum PatchModuleEntriesValue {
    OFF = 0,
    DATA = 1,
    CODE = 2,
    ALL = DATA | CODE
  };

  std::list<ModuleInfo *> instrumented_modules;

  struct CrossModuleLink {
    ModuleInfo *module1;
    ModuleInfo *module2;
    size_t offset1;
    size_t offset2;
  };

  virtual void OnEntrypoint() override;
  virtual void OnProcessCreated() override;
  virtual void OnProcessExit() override;
  virtual void OnModuleLoaded(void *module, char *module_name) override;
  virtual void OnModuleUnloaded(void *module) override;
  virtual bool OnException(Exception *exception_record) override;
  virtual void OnTargetMethodReached() override;
  virtual void OnCrashed(Exception *exception_record) override;

  virtual size_t GetTranslatedAddress(size_t address) override;

  void WriteCode(ModuleInfo *module, void *data, size_t size);
  void WriteCodeAtOffset(ModuleInfo *module, size_t offset, void *data, size_t size);
  size_t AllocateColdCode(ModuleInfo *module, size_t size);
  void WritePointer(ModuleInfo *module, size_t value);
  void WritePointerAtOffset(ModuleInfo *module, size_t value, size_t offset);
  size_t ReadPointer(ModuleInfo *module, size_t offset);

  inline void FixDisp4(ModuleInfo *module, int32_t disp); 

  size_t GetCurrentInstrumentedAddress(ModuleInfo *module);
  void CommitCode(ModuleInfo *module, size_t start_offset, size_t size);
  void FlushDeferredCommits(ModuleInfo *module);
  bool defer_commit = false;
  std::vector<std::pair<size_t, size_t>> deferred_commits;

  ModuleInfo *GetModuleByName(const char *name);
  ModuleInfo *GetModule(size_t address);
  ModuleInfo *GetModuleFromInstrumented(size_t address);
  AddressRange *GetRegion(ModuleInfo *module, size_t address);
  bool IsAddressInAnyInstrumentedModule(size_t address);
  bool IsUninstrumentedIATSlot(ModuleInfo *module, size_t mem_address);

  // instrumentation API
  virtual void OnModuleEntered(ModuleInfo *module, size_t entry_address) {}
  virtual void InstrumentBasicBlock(ModuleInfo *module, size_t bb_address) {}
  virtual void InstrumentEdge(ModuleInfo *previous_module,
                              ModuleInfo *next_module,
                              size_t previous_address,
                              size_t next_address) {}
  virtual bool HasEdgeInstrumentation() { return false; }

  virtual InstructionResult InstrumentInstruction(ModuleInfo *module,
                                                  Instruction& inst,
                                                  size_t bb_address,
                                                  size_t instruction_address);

  virtual void OnModuleInstrumented(ModuleInfo* module);
  virtual void OnModuleUninstrumented(ModuleInfo* module);
  virtual void OnBasicBlcokTranslated(ModuleInfo *module, size_t start_offset, size_t end_offset) { }

  int32_t sp_offset;
  Assembler* assembler_;

  UnwindGenerator* unwind_generator;
  virtual void OnReturnAddress(ModuleInfo *module, size_t original_address, size_t translated_address);
  
  void RegisterHook(Hook *hook);
  
  void InstrumentAddressRange(const char *name, size_t min_address, size_t max_address);

private:
  void AddInstrumentedModule(char* name, bool do_protect);
  bool HandleBreakpoint(void *address);
  void OnInstrumentModuleLoaded(void *module, ModuleInfo *target_module);
  ModuleInfo *IsInstrumentModule(char *module_name);
  void InstrumentAllLoadedModules();
  void InstrumentModule(ModuleInfo *module);
  void ClearInstrumentation(ModuleInfo *module);
  bool TryExecuteInstrumented(char * address);
  size_t GetTranslatedAddress(ModuleInfo *module, size_t address);
  void TranslateBasicBlock(char *address,
                           ModuleInfo *module,
                           std::vector<char *> *queue,
                           std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes);
  void TranslateBasicBlockRecursive(char *address, ModuleInfo *module);
  void FixOffsetOrEnqueue(ModuleInfo *module,
                          uint32_t bb,
                          uint32_t jmp_offset,
                          std::vector<char *> *queue,
                          std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes);
  char *fallthrough_next = NULL;
  void InvalidInstruction(ModuleInfo* module);
  void InvalidInstruction(ModuleInfo* module, size_t original_address);

  // relative jump outside of current module
  void OutsideJump(ModuleInfo* module, size_t address);

  // needed to support cross-module linking
  // on module unloads / reloads
  void InvalidateCrossModuleLink(CrossModuleLink *link);
  void FixCrossModuleLink(CrossModuleLink *link);
  void FixCrossModuleLinks(ModuleInfo *module);
  void InvalidateCrossModuleLinks(ModuleInfo *module);
  void InvalidateCrossModuleLinks();
  void ClearCrossModuleLinks(ModuleInfo *module);
  void ClearCrossModuleLinks();

  void PatchModuleEntries(ModuleInfo* module);

  // functions related to indirect jump/call instrumentation
  void InitGlobalJumptable(ModuleInfo *module);
  void InstrumentIndirect(ModuleInfo *module,
                          Instruction& inst,
                          size_t instruction_address,
                          IndirectInstrumentation mode,
                          size_t bb_address);

  // returns the indirect instrumentation mode that should be used for a particular call
  // can be overriden
  virtual IndirectInstrumentation ShouldInstrumentIndirect(ModuleInfo *module,
                                                           Instruction& inst,
                                                           size_t instruction_address);

  size_t AddTranslatedJump(ModuleInfo *module,
                           ModuleInfo *target_module,
                           size_t original_target,
                           size_t actual_target,
                           size_t list_head_offset,
                           IndirectBreakpoinInfo& breakpoint_info,
                           bool global_indirect,
                           bool preserve_flags = true);
  bool HandleIndirectJMPBreakpoint(void *address);

  void PatchPointersLocal(char* buf, size_t size,
                          std::unordered_map<size_t, size_t>& search_replace,
                          bool commit_code, ModuleInfo* module);
  template<typename T>
  void PatchPointersLocalT(char* buf, size_t size,
                           std::unordered_map<size_t, size_t>& search_replace,
                           bool commit_code, ModuleInfo* module);

  IndirectInstrumentation indirect_instrumentation_mode;

  bool instrument_cross_module_calls;
  bool patch_return_addresses;
  bool persist_instrumentation_data;

  bool trace_basic_blocks;
  bool trace_module_entries;

  bool generate_unwind;
  bool generate_unwind_explicit = false;

  bool page_extend_modules;
  bool rwx_jit;

  // these could be indexed by module1 and module2 for performance
  // but the assumption for now is that there won't be too many of
  // them so a flat structure shoudl be ok for now
  std::list<CrossModuleLink> cross_module_links;

  bool instrumentation_disabled;
  bool instrument_modules_on_load;
  
  bool full_address_map;

  PatchModuleEntriesValue patch_module_entries;
  bool patch_module_entries_explicit = false;
  bool instrumentation_recovered_on_crash = false;
  ModuleInfo *last_crash_patched_module = NULL;
  PatchModuleEntriesValue EffectivePatchModuleEntries(const ModuleInfo *module) const;

  std::list<Hook *> hooks;
  std::unordered_map<uint64_t, Hook *> resolved_hooks;
  
  friend class Asssembler;
  friend class X86Assembler;
  friend class Arm64Assembler;
  friend class ModuleInfo;
  friend class UnwindGenerator;
  friend class Hook;
#if defined(_WIN64)
  friend class WinUnwindGenerator;
#elif __APPLE__
  friend class UnwindGeneratorMacOS;
#endif
};

struct IndirectBreakpoinInfo {
  size_t list_head;
  size_t source_bb;
#ifdef ARM64
  uint8_t branch_register;
#endif
};

constexpr uint8_t MAX_IC_SLOTS = 4;

// Open-addressing flat hash map for uint32_t -> uint32_t (basic_blocks RVA -> JIT offset).
// Eliminates per-node heap allocations and pointer chasing during JIT translation & restarts.
class FlatU32Map {
 public:
  struct Entry {
    uint32_t first;
    uint32_t second;
  };

  static constexpr uint32_t EMPTY_KEY = 0xFFFFFFFFu;
  static constexpr uint32_t TOMB_KEY  = 0xFFFFFFFEu;

  Entry *find(uint32_t key) {
    if (table_.empty() || key >= TOMB_KEY) return end();
    size_t mask = table_.size() - 1;
    size_t idx = hash(key) & mask;
    while (true) {
      uint32_t k = table_[idx].first;
      if (k == key) return &table_[idx];
      if (k == EMPTY_KEY) return end();
      idx = (idx + 1) & mask;
    }
  }

  Entry *end() { return nullptr; }

  void insert(const std::pair<uint32_t, uint32_t> &kv) {
    if (kv.first >= TOMB_KEY) return;
    if (table_.empty() || (used_ + 1) * 10 >= table_.size() * 7) {
      rehash(table_.empty() ? 1024 : table_.size() * 2);
    }
    size_t mask = table_.size() - 1;
    size_t idx = hash(kv.first) & mask;
    size_t first_tomb = (size_t)-1;
    while (true) {
      uint32_t k = table_[idx].first;
      if (k == kv.first) return;
      if (k == EMPTY_KEY) {
        size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
        table_[dst] = {kv.first, kv.second};
        if (first_tomb == (size_t)-1) used_++;
        size_++;
        return;
      }
      if (k == TOMB_KEY && first_tomb == (size_t)-1) {
        first_tomb = idx;
      }
      idx = (idx + 1) & mask;
    }
  }

  void erase(uint32_t key) {
    Entry *e = find(key);
    if (e) {
      e->first = TOMB_KEY;
      size_--;
    }
  }

  void clear() {
    if (!table_.empty()) {
      for (auto &e : table_) e.first = EMPTY_KEY;
    }
    size_ = 0;
    used_ = 0;
  }

  template <typename Fn>
  void for_each(Fn &&fn) const {
    for (const auto &e : table_) {
      if (e.first < TOMB_KEY) {
        fn(e.first, e.second);
      }
    }
  }

 private:
  static inline uint32_t hash(uint32_t k) {
    k ^= k >> 16;
    k *= 0x7feb352du;
    k ^= k >> 15;
    return k;
  }

  void rehash(size_t new_cap) {
    std::vector<Entry> old = std::move(table_);
    table_.assign(new_cap, {EMPTY_KEY, 0});
    size_ = 0;
    used_ = 0;
    size_t mask = new_cap - 1;
    for (const auto &e : old) {
      if (e.first < TOMB_KEY) {
        size_t idx = hash(e.first) & mask;
        while (table_[idx].first != EMPTY_KEY) {
          idx = (idx + 1) & mask;
        }
        table_[idx] = e;
        size_++;
        used_++;
      }
    }
  }

  std::vector<Entry> table_;
  size_t size_ = 0;
  size_t used_ = 0;
};

struct InlineCacheInfo {
  size_t ic_miss_offset;
  size_t ic_hit_offset[MAX_IC_SLOTS];
  size_t ic_jmp_disp_offset[MAX_IC_SLOTS];
  size_t ic_orig_slot_offset[MAX_IC_SLOTS];
  size_t populated_orig[MAX_IC_SLOTS];
  uint32_t callsite_rva;
  bool preserve_flags;
  uint8_t populated_count;
  uint8_t max_slots;
};

struct KnownICTargets {
  uint32_t rva[MAX_IC_SLOTS] = {0, 0, 0, 0};
  uint8_t count = 0;
};

struct CachedCodeRange {
  size_t rva_from;
  size_t rva_to;
  std::vector<char> data;
};

class ModuleInfo {
 public:
  ModuleInfo();
  void ClearInstrumentation();

  std::string module_name;
  void *module_header;
  size_t min_address;
  size_t max_address;
  size_t code_size;
  bool loaded;
  bool instrumented;
  std::list<AddressRange> executable_ranges;

  size_t instrumented_code_size;
  size_t instrumented_code_allocated;
  size_t instrumented_code_cold_end;
  char *instrumented_code_local;
  char *instrumented_code_remote;
  char *instrumented_code_remote_previous;
  void *instrumented_code_shm_handle = NULL;
  bool jit_shared = false;

  FlatU32Map basic_blocks;

  // instrumented address to original address
  std::map<size_t, size_t> address_map;

  size_t br_indirect_newtarget_global;
  size_t br_indirect_newtarget_global_icall = 0;

  // per callsite jumplist breakpoint
  // from breakpoint address to list head offset
  std::unordered_map<size_t, IndirectBreakpoinInfo> br_indirect_newtarget_list;

  // per callsite one-time monomorphic inline cache populate breakpoints
  std::unordered_map<size_t, InlineCacheInfo> br_ic_populate;

  size_t jumptable_offset;
  size_t jumptable_address_offset;
  size_t jumptable_icall_offset = 0;
  size_t jumptable_icall_address_offset = 0;
  size_t jt_dispatch_offset = 0;
  size_t jt_icall_dispatch_offset = 0;

  std::unordered_map<size_t, size_t> invalid_instructions;
  std::unordered_map<size_t, size_t> outside_jumps;
  std::unordered_map<size_t, size_t> tracepoints;

  std::unordered_set<size_t> entry_offsets;
  std::unordered_set<uint32_t> patched_entries_this_run;
  std::unordered_map<uint32_t, std::vector<uint32_t>> data_ptr_slots;
  std::unordered_map<uint32_t, std::vector<size_t>> ext_iat_slots;
  std::vector<std::pair<size_t, size_t>> ext_delay_ranges;
  bool data_ptr_slots_ready = false;
  bool disable_patch_module_entries = false;
  uint32_t patched_entry_crash_count = 0;

  UnwindData *unwind_data;
  
  bool do_protect;
  bool jit_rwx = false;
  bool using_cached_code_ranges = false;

  // Read-only PE IAT snapshot for zero-overhead external DLL call/jmp bypass
  size_t iat_min = 0;
  size_t iat_max = 0;
  std::vector<unsigned char> iat_data;

  // Windows Warbird (?g_Encry) runtime decryption support (zero overhead for non-Warbird DLLs)
  size_t warbird_ntqsi_iat_addr = 0;
  size_t warbird_trampoline_offset = 0;
  size_t warbird_entry_bp = 0;
  size_t warbird_exit_bp = 0;
  int warbird_active_calls = 0;
  std::vector<std::vector<char>> warbird_initial_ranges;
  std::unordered_map<size_t, size_t> warbird_stale_bps;

  // Cross-restart caches (persist across ClearInstrumentation)
  size_t cached_min_address = 0;
  size_t cached_image_size = 0;
  std::vector<CachedCodeRange> cached_code_ranges;
  std::unordered_set<uint32_t> known_indirect_rvas;
  std::unordered_set<uint32_t> known_icall_rvas;
  std::unordered_map<uint32_t, KnownICTargets> known_ic_targets;

  // clients can use this to store additional data
  // about the module
  void *client_data;
};

#endif // TINYINST_H
