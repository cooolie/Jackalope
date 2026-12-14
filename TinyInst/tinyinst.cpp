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

#define  _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdbool.h>
#include <inttypes.h>
#include <algorithm>

#include <list>

#include "tinyinst.h"
#include "hook.h"

#ifdef ARM64
  #include "arch/arm64/arm64_assembler.h"
#else
  #include "arch/x86/x86_assembler.h"
#endif
#if defined(__APPLE__) && defined(ARM64)
  #include <set>
  #include "macOS/dyld_cache_map_parser.h"
#endif

ModuleInfo::ModuleInfo() {
  module_name[0] = 0;
  module_header = NULL;
  min_address = 0;
  max_address = 0;
  loaded = false;
  instrumented = false;
  instrumented_code_local = NULL;
  instrumented_code_remote = NULL;
  instrumented_code_remote_previous = NULL;
  instrumented_code_size = 0;
  unwind_data = NULL;
  client_data = NULL;
  do_protect = true;
}

void ModuleInfo::ClearInstrumentation() {
  instrumented = false;

  if (!using_cached_code_ranges) {
    for (auto iter = executable_ranges.begin(); iter != executable_ranges.end(); iter++) {
      if (iter->data) free(iter->data);
    }
  }
  executable_ranges.clear();
  using_cached_code_ranges = false;
  code_size = 0;

  if (instrumented_code_local && !jit_shared) free(instrumented_code_local);

  instrumented_code_local = NULL;
  instrumented_code_remote = NULL;
  instrumented_code_remote_previous = NULL;
  instrumented_code_shm_handle = NULL;
  jit_shared = false;

  instrumented_code_size = 0;
  instrumented_code_allocated = 0;
  instrumented_code_cold_end = 0;

  basic_blocks.clear();
  address_map.clear();

  br_indirect_newtarget_global = 0;
  br_indirect_newtarget_global_icall = 0;
  br_indirect_newtarget_list.clear();
  br_ic_populate.clear();

  jumptable_offset = 0;
  jumptable_address_offset = 0;
  jumptable_icall_offset = 0;
  jumptable_icall_address_offset = 0;
  jt_dispatch_offset = 0;
  jt_icall_dispatch_offset = 0;

  invalid_instructions.clear();
  outside_jumps.clear();

  tracepoints.clear();
  iat_min = 0;
  iat_max = 0;
  iat_data.clear();
  patched_entries_this_run.clear();
  ext_iat_slots.clear();
  ext_delay_ranges.clear();
  warbird_ntqsi_iat_addr = 0;
  warbird_trampoline_offset = 0;
  warbird_entry_bp = 0;
  warbird_exit_bp = 0;
  warbird_active_calls = 0;
  warbird_initial_ranges.clear();
  warbird_stale_bps.clear();
}

void TinyInst::InvalidateCrossModuleLink(CrossModuleLink *link) {
  ModuleInfo *module1 = link->module1;
  size_t original_value = ReadPointer(module1, link->offset1);
  WritePointerAtOffset(module1, original_value, link->offset1 + child_ptr_size);
  CommitCode(module1, link->offset1 + child_ptr_size, child_ptr_size);
}

void TinyInst::FixCrossModuleLink(CrossModuleLink *link) {
  ModuleInfo *module1 = link->module1;
  ModuleInfo *module2 = link->module2;

  size_t original_value = (size_t)module2->min_address + link->offset2;
  size_t translated_value = GetTranslatedAddress(module2, original_value);

  WritePointerAtOffset(module1, original_value, link->offset1);
  WritePointerAtOffset(module1, translated_value, link->offset1 + child_ptr_size);

  CommitCode(module1, link->offset1, 2 * child_ptr_size);
}

void TinyInst::InvalidateCrossModuleLinks(ModuleInfo *module) {
  for (auto iter = cross_module_links.begin(); iter != cross_module_links.end(); iter++) {
    if (iter->module2 == module) {
      InvalidateCrossModuleLink(&(*iter));
    }
  }
}

void TinyInst::InvalidateCrossModuleLinks() {
  for (auto iter = cross_module_links.begin(); iter != cross_module_links.end(); iter++) {
    InvalidateCrossModuleLink(&(*iter));
  }
}

void TinyInst::FixCrossModuleLinks(ModuleInfo *module) {
  for (auto iter = cross_module_links.begin(); iter != cross_module_links.end(); iter++) {
    if (iter->module2 == module) {
      FixCrossModuleLink(&(*iter));
    }
  }
}

void TinyInst::ClearCrossModuleLinks(ModuleInfo *module) {
  auto iter = cross_module_links.begin();
  while (iter != cross_module_links.end()) {
    if (iter->module1 == module) {
      iter = cross_module_links.erase(iter);
    } else {
      iter++;
    }
  }
}

void TinyInst::ClearCrossModuleLinks() {
  cross_module_links.clear();
}

// Global jumptable for indirect jumps/calls.
// This is an array of size JUMPTABLE_SIZE where each entry initially
// points to indirect_breakpoint_address.
// When a new indirect jump/call target is detected, this will cause a breakpoint
// which will be resolved by adding a new entry into this hashtable.
void TinyInst::InitGlobalJumptable(ModuleInfo *module) {
  size_t code_size_before = module->instrumented_code_allocated;

  module->jumptable_offset = module->instrumented_code_allocated;

  module->br_indirect_newtarget_global =
    (size_t)module->instrumented_code_remote +
    module->instrumented_code_allocated +
    JUMPTABLE_SIZE * child_ptr_size +
    child_ptr_size;

  for (size_t i = 0; i < JUMPTABLE_SIZE; i++) {
    WritePointer(module, module->br_indirect_newtarget_global);
  }

  module->jumptable_address_offset = module->instrumented_code_allocated;
  WritePointer(module, (size_t)module->instrumented_code_remote + module->jumptable_offset);

  assembler_->Breakpoint(module);
  assembler_->EmitGlobalJumptableDispatch(
      module, module->jumptable_address_offset, &module->jt_dispatch_offset);

#ifndef ARM64
  if (child_ptr_size == 8) {
    module->jumptable_icall_offset = module->instrumented_code_allocated;
    module->br_indirect_newtarget_global_icall =
      (size_t)module->instrumented_code_remote +
      module->instrumented_code_allocated +
      JUMPTABLE_SIZE * child_ptr_size +
      child_ptr_size;

    for (size_t i = 0; i < JUMPTABLE_SIZE; i++) {
      WritePointer(module, module->br_indirect_newtarget_global_icall);
    }

    module->jumptable_icall_address_offset = module->instrumented_code_allocated;
    WritePointer(module, (size_t)module->instrumented_code_remote + module->jumptable_icall_offset);

    assembler_->Breakpoint(module);
    assembler_->EmitGlobalJumptableDispatch(
        module, module->jumptable_icall_address_offset,
        &module->jt_icall_dispatch_offset);
  }
#endif

  size_t code_size_after = module->instrumented_code_allocated;

  CommitCode(module, code_size_before, (code_size_after - code_size_before));
}

// gets the current code address in the instrumented code
// *in the child process*
size_t TinyInst::GetCurrentInstrumentedAddress(ModuleInfo *module) {
  return (size_t)module->instrumented_code_remote + module->instrumented_code_allocated;
}

// Writes the modified code from the debugger process into the target process
void TinyInst::CommitCode(ModuleInfo *module, size_t start_offset, size_t size) {
  if (!module->instrumented_code_remote) return;
  if (size == 0) return;
  if (module->jit_shared) return;
  if (defer_commit) {
    deferred_commits.push_back({start_offset, size});
    return;
  }

  RemoteWrite(module->instrumented_code_remote + start_offset,
              module->instrumented_code_local + start_offset,
              size);
}

void TinyInst::FlushDeferredCommits(ModuleInfo *module) {
  if (!module->instrumented_code_remote || module->jit_shared || deferred_commits.empty()) {
    deferred_commits.clear();
    return;
  }
  size_t min_off = deferred_commits[0].first;
  size_t max_off = min_off + deferred_commits[0].second;
  for (size_t i = 1; i < deferred_commits.size(); i++) {
    size_t s = deferred_commits[i].first;
    size_t e = s + deferred_commits[i].second;
    if (s < min_off) min_off = s;
    if (e > max_off) max_off = e;
  }
  if (max_off > min_off) {
    if (!module->jit_rwx) {
      RemoteProtect(module->instrumented_code_remote + min_off, max_off - min_off, READWRITE);
    }
    for (const auto &patch : deferred_commits) {
      RemoteWrite(module->instrumented_code_remote + patch.first,
                  module->instrumented_code_local + patch.first,
                  patch.second);
    }
    if (!module->jit_rwx) {
      RemoteProtect(module->instrumented_code_remote + min_off, max_off - min_off, READEXECUTE);
    }
  }
  deferred_commits.clear();
}

// Checks if there is sufficient space and writes code at the current offset
void TinyInst::WriteCode(ModuleInfo *module, void *data, size_t size) {
  size_t limit = module->instrumented_code_cold_end ? module->instrumented_code_cold_end : module->instrumented_code_size;
  if (module->instrumented_code_allocated + size > limit) {
    FATAL("Insufficient memory allocated for instrumented code");
  }

  memcpy(module->instrumented_code_local + module->instrumented_code_allocated, data, size);
  module->instrumented_code_allocated += size;
}

size_t TinyInst::AllocateColdCode(ModuleInfo *module, size_t size) {
  size = (size + 7) & ~(size_t)7;
  if (module->instrumented_code_cold_end < size ||
      module->instrumented_code_cold_end - size < module->instrumented_code_allocated) {
    FATAL("Insufficient memory allocated for cold instrumented code");
  }
  module->instrumented_code_cold_end -= size;
  return module->instrumented_code_cold_end;
}

// Checks if there is sufficient space and writes code at the chosen offset
void TinyInst::WriteCodeAtOffset(ModuleInfo *module, size_t offset, void *data, size_t size) {
  if (offset + size > module->instrumented_code_size) {
    FATAL("Insufficient memory allocated for instrumented code");
  }

  memcpy(module->instrumented_code_local + offset, data, size);

  if (offset + size > module->instrumented_code_allocated) {
    module->instrumented_code_allocated = offset + size;
  }
}

// writes a pointer to the instrumented code
void TinyInst::WritePointer(ModuleInfo *module, size_t value) {
  size_t limit = module->instrumented_code_cold_end ? module->instrumented_code_cold_end : module->instrumented_code_size;
  if (module->instrumented_code_allocated + child_ptr_size > limit) {
    FATAL("Insufficient memory allocated for instrumented code");
  }

  if (child_ptr_size == 8) {
    *(uint64_t *)(module->instrumented_code_local + module->instrumented_code_allocated) =
      (uint64_t)value;
  } else {
    *(uint32_t *)(module->instrumented_code_local + module->instrumented_code_allocated) =
      (uint32_t)value;
  }

  module->instrumented_code_allocated += child_ptr_size;
}

// writes a pointer to the instrumented code
void TinyInst::WritePointerAtOffset(ModuleInfo *module, size_t value, size_t offset) {
  if (offset + child_ptr_size > module->instrumented_code_size) {
    FATAL("Insufficient memory allocated for instrumented code");
  }

  if (child_ptr_size == 8) {
    *(uint64_t *)(module->instrumented_code_local + offset) = (uint64_t)value;
  } else {
    *(uint32_t *)(module->instrumented_code_local + offset) = (uint32_t)value;
  }

  if (offset + child_ptr_size > module->instrumented_code_allocated) {
    module->instrumented_code_allocated += offset + child_ptr_size;
  }
}

// reads a pointer from the instrumented code
size_t TinyInst::ReadPointer(ModuleInfo *module, size_t offset) {
  if (child_ptr_size == 8) {
    return (size_t)(*(uint64_t *)(module->instrumented_code_local + offset));
  } else {
    return (size_t)(*(uint32_t *)(module->instrumented_code_local + offset));
  }
}

// fixes an offset in the jump instruction (at offset jmp_offset in the
// instrumented code) to jump to the given basic block (at offset bb in the
// original code) in case the basic block hasn't been instrumented yet, queues
// it for instrumentation
void TinyInst::FixOffsetOrEnqueue(
    ModuleInfo *module,
    uint32_t bb,
    uint32_t jmp_offset,
    std::vector<char *> *queue,
    std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes) {
  auto iter = module->basic_blocks.find(bb);
  if (iter == module->basic_blocks.end()) {
    char *address = (char *)module->min_address + bb;
    queue->push_back(address);
    offset_fixes->push_back({bb, jmp_offset});
  } else {
    assembler_->FixOffset(module, jmp_offset, iter->second);
  }
}

// various breakpoints
bool TinyInst::HandleBreakpoint(void *address) {
  ModuleInfo *module = GetModuleFromInstrumented((size_t)address);
  if (!module) return false;

  // bb tracing
  if (trace_basic_blocks) {
    auto iter = module->tracepoints.find((size_t)address);
    if (iter != module->tracepoints.end()) {

      printf("TRACE: Executing basic block, original at %p, instrumented at %p\n",
             (void *)iter->second, (void *)iter->first);

      return true;
    } else {
      printf("TRACE: Breakpoint\n");
    }
  }

  // indirect jump new target
  if (HandleIndirectJMPBreakpoint(address)) return true;

#ifdef _WIN64
  if (module->warbird_entry_bp != 0) {
    if ((size_t)address == module->warbird_entry_bp) {
      if (module->warbird_active_calls == 0 && module->do_protect) {
        for (auto &range : module->executable_ranges) {
          RemoteProtect((void *)range.from, range.to - range.from, READEXECUTE);
        }
      }
      module->warbird_active_calls++;
      return true;
    }
    if ((size_t)address == module->warbird_exit_bp) {
      if (module->warbird_active_calls > 0) {
        module->warbird_active_calls--;
      }
      int32_t nt_status = (int32_t)GetRegister(RAX);
      if (nt_status >= 0) {
        size_t remote_base = (size_t)module->instrumented_code_remote;
        std::vector<std::pair<uint32_t, uint32_t>> stale_blocks;
        size_t range_idx = 0;
        for (auto &range : module->executable_ranges) {
          size_t cur_idx = range_idx++;
          if (!range.data || range.to <= range.from ||
              cur_idx >= module->warbird_initial_ranges.size()) {
            continue;
          }
          size_t range_sz = range.to - range.from;
          const auto &init_buf = module->warbird_initial_ranges[cur_idx];
          if (init_buf.size() != range_sz) continue;

          std::vector<char> live_buf(range_sz);
          if (!TryRemoteRead((void *)range.from, live_buf.data(), range_sz)) {
            continue;
          }
          if (memcmp(live_buf.data(), range.data, range_sz) == 0) continue;

          std::vector<uint8_t> decrypted_mask((range_sz + 15) / 16, 0);
          bool any_decrypted = false;
          for (size_t off = 0; off < range_sz; off += 16) {
            size_t chunk_len = (range_sz - off < 16) ? (range_sz - off) : 16;
            if (memcmp(live_buf.data() + off, range.data + off, chunk_len) != 0 &&
                memcmp(live_buf.data() + off, init_buf.data() + off, chunk_len) != 0) {
              decrypted_mask[off / 16] = 1;
              any_decrypted = true;
            }
          }
          if (!any_decrypted) continue;

          module->basic_blocks.for_each([&](uint32_t rva, uint32_t instr_off) {
            size_t orig_addr = module->min_address + rva;
            if (orig_addr >= range.from && orig_addr < range.to) {
              size_t rel_off = orig_addr - range.from;
              if (decrypted_mask[rel_off / 16]) {
                stale_blocks.push_back({rva, instr_off});
              }
            }
          });
          for (size_t off = 0; off < range_sz; off += 16) {
            if (decrypted_mask[off / 16]) {
              size_t chunk_len = (range_sz - off < 16) ? (range_sz - off) : 16;
              memcpy(range.data + off, live_buf.data() + off, chunk_len);
            }
          }
        }
        for (const auto &sb : stale_blocks) {
          module->basic_blocks.erase(sb.first);
          unsigned char int3_op = 0xCC;
          WriteCodeAtOffset(module, sb.second, &int3_op, 1);
          CommitCode(module, sb.second, 1);
          module->warbird_stale_bps[remote_base + sb.second] =
              module->min_address + sb.first;
        }
      }
      if (module->warbird_active_calls == 0 && module->do_protect) {
        for (auto &range : module->executable_ranges) {
          RemoteProtect((void *)range.from, range.to - range.from, READONLY);
        }
      }
      return true;
    }
    auto stale_iter = module->warbird_stale_bps.find((size_t)address);
    if (stale_iter != module->warbird_stale_bps.end()) {
      size_t orig_addr = stale_iter->second;
      size_t new_translated = GetTranslatedAddress(module, orig_addr);
      size_t bp_off = (size_t)address - (size_t)module->instrumented_code_remote;
      int64_t rel = (int64_t)new_translated - (int64_t)((size_t)address + 5);
      if (llabs(rel) <= 0x7FFFFFFF && bp_off + 5 <= module->instrumented_code_allocated) {
        bool overlap = false;
        module->basic_blocks.for_each([&](uint32_t, uint32_t off) {
          if (off > bp_off && off < bp_off + 5) overlap = true;
        });
        if (!overlap) {
          for (const auto &kv : module->warbird_stale_bps) {
            if (kv.first > (size_t)address && kv.first < (size_t)address + 5) {
              overlap = true;
              break;
            }
          }
        }
        if (!overlap) {
          unsigned char jmp5[5] = {0xE9, 0, 0, 0, 0};
          int32_t disp = (int32_t)rel;
          memcpy(jmp5 + 1, &disp, 4);
          WriteCodeAtOffset(module, bp_off, jmp5, 5);
          CommitCode(module, bp_off, 5);
          module->warbird_stale_bps.erase(stale_iter);
        }
      }
      new_translated = unwind_generator->MaybeRedirectExecution(module, new_translated);
      SetRegister(ARCH_PC, new_translated);
      return true;
    }
  }
#endif

  // invalid instruction
  auto inv_iter = module->invalid_instructions.find((size_t)address);
  if (inv_iter != module->invalid_instructions.end()) {
    size_t orig_addr = inv_iter->second;
    if (orig_addr) {
      AddressRange *range = GetRegion(module, orig_addr);
      if (range && orig_addr >= range->from && orig_addr < range->to) {
        size_t max_len = range->to - orig_addr;
        size_t check_len = (max_len > 4096) ? 4096 : max_len;
        std::vector<char> live_buf(check_len);
        RemoteRead((void *)orig_addr, live_buf.data(), check_len);
        char *snap_ptr = range->data + (orig_addr - range->from);
        if (memcmp(live_buf.data(), snap_ptr, check_len) != 0) {
          // Runtime-decrypted / self-modified code detected (e.g. Warbird).
          // Refresh local code snapshot from live memory and re-translate.
          memcpy(snap_ptr, live_buf.data(), check_len);
          uint32_t orig_rva = (uint32_t)(orig_addr - module->min_address);
          module->basic_blocks.erase(orig_rva);
          size_t new_translated = GetTranslatedAddress(module, orig_addr);
          size_t bp_off = (size_t)address - (size_t)module->instrumented_code_remote;
          int64_t rel = (int64_t)new_translated - (int64_t)((size_t)address + 5);
          if (llabs(rel) <= 0x7FFFFFFF) {
            unsigned char jmp5[5] = {0xE9, 0, 0, 0, 0};
            int32_t disp = (int32_t)rel;
            memcpy(jmp5 + 1, &disp, 4);
            WriteCodeAtOffset(module, bp_off, jmp5, 5);
            CommitCode(module, bp_off, 5);
          }
          module->invalid_instructions.erase(inv_iter);
          new_translated = unwind_generator->MaybeRedirectExecution(module, new_translated);
          SetRegister(ARCH_PC, new_translated);
          return true;
        }
      }
    }
    WARN("Attempting to execute an instruction TinyInst couldn't translate");
    WARN("This could be either due to a bug in the target or the bug/incompatibility in TinyInst");
    WARN("The target will crash now");
    return true;
  }

  auto iter = module->outside_jumps.find((size_t)address);
  if (iter != module->outside_jumps.end()) {

    // WARN("Executing relative jump outside the current module");
    SetRegister(ARCH_PC, iter->second);

    return true;
  }

  if(unwind_generator->HandleBreakpoint(module, address)) {
    return true;
  }
  
  for(auto iter = hooks.begin(); iter != hooks.end(); iter++) {
    if((*iter)->HandleBreakpoint(module, address)) return true;
  }

  return false;
}

// handles a breakpoint that occurs
// when an indirect jump or call wants to go to a previously
// unseen target
bool TinyInst::HandleIndirectJMPBreakpoint(void *address) {
  if (indirect_instrumentation_mode == II_NONE) return false;

  ModuleInfo *module = GetModuleFromInstrumented((size_t)address);
  if (!module) return false;

  bool is_indirect_breakpoint = false;
  bool global_indirect;
  bool preserve_flags = true;

  size_t list_head_offset;

  IndirectBreakpoinInfo bp_info = {};
  if ((size_t)address == module->br_indirect_newtarget_global) {
    is_indirect_breakpoint = true;
    global_indirect = true;
  } else if (module->br_indirect_newtarget_global_icall &&
             (size_t)address == module->br_indirect_newtarget_global_icall) {
    is_indirect_breakpoint = true;
    global_indirect = true;
    preserve_flags = false;
  } else {
    auto ic_iter = module->br_ic_populate.find((size_t)address);
    if (ic_iter != module->br_ic_populate.end()) {
      InlineCacheInfo &ic = ic_iter->second;
      uint8_t max_slots = ic.max_slots ? ic.max_slots : 2;
      if (ic.populated_count >= max_slots) {
        // Another thread in a multithreaded target already patched 0xCC -> 0x53
        SetRegister(ARCH_PC, (size_t)address);
        return true;
      }

      size_t original_address = GetRegister(ORIG_ADDR_REG);
      for (uint8_t i = 0; i < ic.populated_count; i++) {
        if (ic.populated_orig[i] == original_address) {
          size_t continue_address = (size_t)module->instrumented_code_remote + ic.ic_hit_offset[i];
          ModuleInfo *tm = GetModule(original_address);
          if (tm) {
            continue_address = unwind_generator->MaybeRedirectExecution(tm, continue_address);
          }
          SetRegister(ARCH_PC, continue_address);
          return true;
        }
      }

      uint8_t slot = ic.populated_count;
      ModuleInfo *target_module = GetModule(original_address);
      size_t target_addr = 0;
      bool can_cache = false;

      if (target_module == module) {
        target_addr = GetTranslatedAddress(module, original_address);
        can_cache = true;
      } else if (!target_module && !IsAddressInAnyInstrumentedModule(original_address) &&
                 resolved_hooks.find(original_address) == resolved_hooks.end()) {
        target_addr = original_address;
        can_cache = true;
      }

      if (can_cache) {
        size_t jmp_end_remote = (size_t)module->instrumented_code_remote + ic.ic_jmp_disp_offset[slot] + 4;
        int64_t rel = (int64_t)target_addr - (int64_t)jmp_end_remote;
        if (llabs(rel) <= 0x7FFFFFFF) {
          if (slot + 1 >= max_slots) {
            // Final slot: patch 0xCC -> 0x53 (push rbx) so overflow targets hit global jumptable
            module->instrumented_code_local[ic.ic_miss_offset] = 0x53;
            CommitCode(module, ic.ic_miss_offset, 1);
          }
          *(int32_t *)(module->instrumented_code_local + ic.ic_jmp_disp_offset[slot]) = (int32_t)rel;
          CommitCode(module, ic.ic_jmp_disp_offset[slot], 4);
#if defined(_MSC_VER)
          MemoryBarrier();
#else
          __sync_synchronize();
#endif
          *(uint64_t *)(module->instrumented_code_local + ic.ic_orig_slot_offset[slot]) = (uint64_t)original_address;
          CommitCode(module, ic.ic_orig_slot_offset[slot], 8);

          ic.populated_orig[slot] = original_address;
          ic.populated_count = slot + 1;

          if (target_module == module) {
            uint32_t target_rva = (uint32_t)(original_address - module->min_address);
            KnownICTargets &known = module->known_ic_targets[ic.callsite_rva];
            bool exists = false;
            for (uint8_t k = 0; k < known.count; k++) {
              if (known.rva[k] == target_rva) {
                exists = true;
                break;
              }
            }
            if (!exists && known.count < max_slots && known.count < MAX_IC_SLOTS) {
              known.rva[known.count++] = target_rva;
            }
            if (ic.preserve_flags) {
              module->known_indirect_rvas.insert(target_rva);
            } else {
              module->known_icall_rvas.insert(target_rva);
            }
          }

          size_t continue_address = (size_t)module->instrumented_code_remote + ic.ic_hit_offset[slot];
          if (target_module) {
            continue_address = unwind_generator->MaybeRedirectExecution(target_module, continue_address);
          }
          SetRegister(ARCH_PC, continue_address);
          return true;
        }
      }

      // Cross-module or out-of-range: re-execute at ic_miss (now `push rbx`) into global jumptable
      module->instrumented_code_local[ic.ic_miss_offset] = 0x53;
      CommitCode(module, ic.ic_miss_offset, 1);
      ic.populated_count = max_slots;
      SetRegister(ARCH_PC, (size_t)address);
      return true;
    }

    auto iter = module->br_indirect_newtarget_list.find((size_t)address);
    if (iter != module->br_indirect_newtarget_list.end()) {
      is_indirect_breakpoint = true;
      global_indirect = false;
      bp_info = iter->second;
      list_head_offset = iter->second.list_head;
    }
  }
  if (!is_indirect_breakpoint) return false;

  size_t original_address = GetRegister(ORIG_ADDR_REG);

  // if it's a global indirect, list head must be calculated from target
  // otherwise it's a per-callsite indirect and the list head was set earlier
  if (global_indirect) {
#ifdef ARM64
    list_head_offset = module->jumptable_offset +
                       (original_address & ((JUMPTABLE_SIZE - 1) * child_ptr_size));
#else
    size_t table_base = preserve_flags ? module->jumptable_offset : module->jumptable_icall_offset;
    if (child_ptr_size == 8) {
      size_t hash_idx = (original_address ^ (original_address >> 12)) & (JUMPTABLE_SIZE - 1);
      list_head_offset = table_base + hash_idx * 8;
    } else {
      list_head_offset = table_base +
                         (original_address & ((JUMPTABLE_SIZE - 1) * child_ptr_size));
    }
#endif
  }

  size_t translated_address;
  ModuleInfo *target_module = GetModule((size_t)original_address);

  if (target_module == module) {
    translated_address = GetTranslatedAddress(module, original_address);
  } else if (target_module && instrument_cross_module_calls) {
    translated_address = GetTranslatedAddress(target_module, original_address);
  } else {
    translated_address = original_address;
  }

  // printf("Adding jumptable entry, %p -> %p\n",
  //        (void *)original_address, (void *)translated_address);

  size_t entry_offset = AddTranslatedJump(module,
                                          target_module,
                                          original_address,
                                          translated_address,
                                          list_head_offset,
                                          bp_info,
                                          global_indirect,
                                          preserve_flags);

  if (global_indirect && target_module == module) {
    uint32_t target_rva = (uint32_t)(original_address - module->min_address);
    if (preserve_flags) {
      module->known_indirect_rvas.insert(target_rva);
    } else {
      module->known_icall_rvas.insert(target_rva);
    }
  }

  size_t continue_address = (size_t)module->instrumented_code_remote + entry_offset;

  if (target_module) {
    continue_address = unwind_generator->MaybeRedirectExecution(target_module, continue_address);
  }

  // redirect execution to just created entry which should handle it immediately
  SetRegister(ARCH_PC, continue_address);
  return true;
}


// adds another observed original_target -> actual_target pair
// to the golbal jumptable at the appropriate location
size_t TinyInst::AddTranslatedJump(ModuleInfo *module,
                                   ModuleInfo *target_module,
                                   size_t original_target,
                                   size_t actual_target,
                                   size_t list_head_offset,
                                   IndirectBreakpoinInfo& breakpoint_info,
                                   bool global_indirect,
                                   bool preserve_flags) {
  size_t entry_offset = module->instrumented_code_allocated;

  size_t previous;
  size_t previous_offset;

  // gets the previous list head
  if (child_ptr_size == 8) {
    previous = (size_t)
      (*(uint64_t *)(module->instrumented_code_local + list_head_offset));
  } else {
    previous =
        *(uint32_t *)(module->instrumented_code_local + list_head_offset);
  }
  previous_offset = previous - (size_t)module->instrumented_code_remote;

  assembler_->TranslateJmp(module,
                           target_module,
                           original_target,
                           actual_target,
                           breakpoint_info,
                           global_indirect,
                           previous_offset,
                           preserve_flags);

  if (target_module && (module != target_module)) {
    CrossModuleLink link;
    link.module1 = module;
    link.module2 = target_module;
    link.offset1 = module->instrumented_code_allocated;
    link.offset2 = original_target - (size_t)target_module->min_address;
    // printf("Cross module link to %p\n", (void *)original_target);
    cross_module_links.push_back(link);
  }

  WritePointer(module, original_target);
#ifdef ARM64
  WritePointer(module, actual_target);
#else
  if (target_module != module) {
    WritePointer(module, actual_target);
  }
#endif

  // add to the head of the linked list
  if (child_ptr_size == 8) {
    *(uint64_t *)(module->instrumented_code_local + list_head_offset) =
      (uint64_t)((size_t)module->instrumented_code_remote + entry_offset);
  } else {
    *(uint32_t *)(module->instrumented_code_local + list_head_offset) =
      (uint32_t)((size_t)module->instrumented_code_remote + entry_offset);
  }

  CommitCode(module, list_head_offset, child_ptr_size);
  CommitCode(module,
             entry_offset,
             module->instrumented_code_allocated - entry_offset);

  return entry_offset;
}

TinyInst::IndirectInstrumentation TinyInst::ShouldInstrumentIndirect(
  ModuleInfo *module,
  Instruction& inst,
  size_t instruction_address) {

  if (inst.iclass == InstructionClass::RET) {
    if (!patch_return_addresses) {
      return II_NONE;
    }
  } else {
    if ((inst.iclass != InstructionClass::IJUMP) &&
        (inst.iclass != InstructionClass::ICALL))
      return II_NONE;

    // Bypass instrumentation for RIP-relative read-only IAT calls/jumps
    // targeting uninstrumented external DLLs (e.g., ntdll/kernel32/ucrtbase/mfplat).
    if (child_ptr_size == 8 && !HasEdgeInstrumentation() && module->iat_min) {
      size_t mem_address = 0;
      if (assembler_->IsRipRelative(module, inst, instruction_address, &mem_address) &&
          IsUninstrumentedIATSlot(module, mem_address)) {
        return II_NONE;
      }
    }
  }

  if (indirect_instrumentation_mode != II_AUTO) {
    return indirect_instrumentation_mode;
  } else {
    // default to the most performant mode which is II_GLOBAL
#ifdef ARM64
    return II_LOCAL;
#else
    return II_GLOBAL;
#endif
  }
}

// when an invalid instruction is encountered
// emit a breakpoint followed by crashing the process
void TinyInst::InvalidInstruction(ModuleInfo *module) {
  InvalidInstruction(module, 0);
}

void TinyInst::InvalidInstruction(ModuleInfo *module, size_t original_address) {
  size_t breakpoint_address = (size_t)module->instrumented_code_remote +
                              module->instrumented_code_allocated;
  assembler_->Breakpoint(module);
#ifndef ARM64
  // Reserve 4 extra bytes after 0xCC so a 5-byte JMP rel32 can patch in-place on SMC re-translation.
  for (int i = 0; i < 4; i++) {
    assembler_->Nop(module);
  }
#endif
  module->invalid_instructions[breakpoint_address] = original_address;
  assembler_->Crash(module);
}

void TinyInst::OutsideJump(ModuleInfo* module, size_t address) {
#ifdef ARM64
  size_t breakpoint_address = (size_t)module->instrumented_code_remote +
    module->instrumented_code_allocated;
  assembler_->Breakpoint(module);
  module->outside_jumps[breakpoint_address] = address;
#else
  assembler_->JmpAddress(module, address);
#endif
}

void TinyInst::InstrumentIndirect(ModuleInfo *module,
                                  Instruction& inst,
                                  size_t instruction_address,
                                  IndirectInstrumentation mode,
                                  size_t bb_address)
{
  if (mode == II_GLOBAL) {
    assembler_->InstrumentGlobalIndirect(module, inst, instruction_address);
  } else if (mode == II_LOCAL) {
    assembler_->InstrumentLocalIndirect(module, inst, instruction_address, bb_address);
  } else {
    FATAL("Unexpected IndirectInstrumentation value");
  }
}

void TinyInst::TranslateBasicBlock(char *address,
                                   ModuleInfo *module,
                                   std::vector<char *> *queue,
                                   std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes) {
  uint32_t original_offset = (uint32_t)((size_t)address - (size_t)(module->min_address));
  uint32_t translated_offset = (uint32_t)module->instrumented_code_allocated;

  unwind_generator->OnBasicBlockStart(module,
    (size_t)address,
    GetCurrentInstrumentedAddress(module));

  // printf("Instrumenting bb, original at %p, instrumented at %p\n",
  //        address, module->instrumented_code_remote + translated_offset);

  module->basic_blocks.insert({ original_offset, translated_offset });

  AddressRange *range = GetRegion(module, (size_t)address);
  if (!range) {
    // just insert a jump to address
    assembler_->JmpAddress(module, (size_t)address);
    return;
  }

  uint32_t range_offset = (uint32_t)((size_t)address - (size_t)range->from);
  size_t code_size = (uint32_t)((size_t)range->to - (size_t)address);
  char *code_ptr = range->data + range_offset;

  size_t offset = 0, last_offset = 0;

  if (trace_basic_blocks) {
    size_t breakpoint_address = GetCurrentInstrumentedAddress(module);
    assembler_->Breakpoint(module);
    module->tracepoints[breakpoint_address] = (size_t)address;
  } else if (GetTargetMethodAddress()) {
    // hack, allow 1 or 4 byte of unused space at the beginning
    // of the target method. This is needed because we
    // are setting a brekpoint here. If this breakpoint falls
    // into code inserted by the client, and the client modifies
    // that code later, we loose the breakpoint.
    if(GetTargetMethodAddress() == address) {
      assembler_->Nop(module);
    }
  }

  // write pre-bb instrumentation
  InstrumentBasicBlock(module, (size_t)address);

  Instruction inst;
  while (true) {
    bool success =
      assembler_->DecodeInstruction(
        inst,
        (const unsigned char *)(code_ptr + offset),
        (unsigned int)(code_size - offset));

    if (!success) break;

    unwind_generator->OnInstruction(module,
      (size_t)address + offset,
      GetCurrentInstrumentedAddress(module));

    if(full_address_map) {
      size_t original_address = (size_t)address + offset;
      size_t instrumented_address = GetCurrentInstrumentedAddress(module);
      module->address_map[instrumented_address] = original_address;
    }
    
    // instruction-level-instrumentation
    InstructionResult instrumentation_result =
      InstrumentInstruction(module, inst, (size_t)address, (size_t)address + offset);

    switch (instrumentation_result) {
    case INST_HANDLED:
      offset += inst.length;
      continue;
    case INST_STOPBB:
      unwind_generator->OnBasicBlockEnd(module,
        (size_t)address + offset + inst.length,
        GetCurrentInstrumentedAddress(module));
      return;
    case INST_NOTHANDLED:
    default:
      break;
    }

    last_offset = offset;
    offset += inst.length;

    if (inst.bbend) break;

    assembler_->FixInstructionAndOutput(module, inst, (const unsigned char *)(code_ptr + last_offset), (const unsigned char *)(address + last_offset));
  }

  if (!inst.bbend) {
    // WARN("Could not find end of bb at %p.\n", address);
    InvalidInstruction(module, (size_t)address + offset);
    unwind_generator->OnBasicBlockEnd(module,
      (size_t)address + offset,
      GetCurrentInstrumentedAddress(module));
    return;
  }

  assembler_->HandleBasicBlockEnd(address, module, queue, offset_fixes, inst, code_ptr, offset, last_offset);
  unwind_generator->OnBasicBlockEnd(module,
    (size_t)address + offset,
    GetCurrentInstrumentedAddress(module));

  OnBasicBlcokTranslated(module, original_offset, original_offset + last_offset);
}

// starting from address, starts instrumenting code in the module
// any other basic blocks detected during instrumentation
// (e.g. jump, call targets) get added to the queue
// and instrumented as well
void TinyInst::TranslateBasicBlockRecursive(char *address, ModuleInfo *module) {
  std::vector<char *> queue;
  std::vector<std::pair<uint32_t, uint32_t>> offset_fixes;
  queue.reserve(64);
  offset_fixes.reserve(128);

  size_t code_size_before = module->instrumented_code_allocated;

  fallthrough_next = NULL;
  TranslateBasicBlock(address, module, &queue, &offset_fixes);

  while (fallthrough_next || !queue.empty()) {
    if (fallthrough_next) {
      address = fallthrough_next;
      fallthrough_next = NULL;
    } else {
      address = queue.back();
      queue.pop_back();
    }
    uint32_t off = (uint32_t)((size_t)address - (size_t)module->min_address);
    if (module->basic_blocks.find(off) != module->basic_blocks.end()) {
      continue;
    }
    TranslateBasicBlock(address, module, &queue, &offset_fixes);
  }

  for (auto iter = offset_fixes.begin(); iter != offset_fixes.end(); iter++) {
    uint32_t bb = iter->first;
    uint32_t jmp_offset = iter->second;

    auto bb_iter = module->basic_blocks.find(bb);
    if (bb_iter == module->basic_blocks.end()) {
      FATAL("Couldn't fix jump offset\n");
    }

    assembler_->FixOffset(module, jmp_offset, bb_iter->second);
  }

  size_t code_size_after = module->instrumented_code_allocated;

  // Commit everything in one go here
  CommitCode(module, code_size_before, (code_size_after - code_size_before));
}

// gets ModuleInfo for the module specified by name
ModuleInfo *TinyInst::GetModuleByName(const char *name) {
  for (auto iter = instrumented_modules.begin(); iter != instrumented_modules.end(); iter++) {
    ModuleInfo *cur_module = *iter;
    if (_stricmp(cur_module->module_name.c_str(), name) == 0) {
      return cur_module;
    }
  }

  return NULL;
}

bool TinyInst::IsAddressInAnyInstrumentedModule(size_t address) {
  for (auto iter = instrumented_modules.begin(); iter != instrumented_modules.end(); iter++) {
    ModuleInfo *cur_module = *iter;
    if (!cur_module->loaded) continue;
    if ((address >= (size_t)cur_module->min_address) &&
        (address < (size_t)cur_module->max_address)) {
      return true;
    }
  }
  return false;
}

bool TinyInst::IsUninstrumentedIATSlot(ModuleInfo *module, size_t mem_address) {
  if (!module->iat_min || mem_address < module->iat_min ||
      mem_address + child_ptr_size > module->iat_max) {
    return false;
  }
  size_t off = mem_address - module->iat_min;
  if (off % child_ptr_size != 0) return false;
  size_t target_addr = 0;
  if (child_ptr_size == 8) {
    memcpy(&target_addr, module->iat_data.data() + off, 8);
  } else {
    uint32_t v = 0;
    memcpy(&v, module->iat_data.data() + off, 4);
    target_addr = v;
  }
  if (target_addr == 0) return false;
  if (IsAddressInAnyInstrumentedModule(target_addr)) return false;
  if (resolved_hooks.find(target_addr) != resolved_hooks.end()) return false;
  return true;
}

// gets module corresponding to address
ModuleInfo *TinyInst::GetModule(size_t address) {
  for (auto iter = instrumented_modules.begin(); iter != instrumented_modules.end(); iter++) {
    ModuleInfo *cur_module = *iter;
    if (!cur_module->loaded) continue;
    if (!cur_module->instrumented) continue;
    if ((address >= (size_t)cur_module->min_address) &&
        (address < (size_t)cur_module->max_address))
    {
      if (GetRegion(cur_module, address)) {
        return cur_module;
      }
    }
  }

  return NULL;
}

// gets a memory region corresponding to address
AddressRange *TinyInst::GetRegion(ModuleInfo *module, size_t address) {
  for (auto iter = module->executable_ranges.begin();
       iter != module->executable_ranges.end(); iter++)
  {
    AddressRange *cur_range = &(*iter);
    if (((size_t)address >= cur_range->from) && ((size_t)address < cur_range->to)) {
      return cur_range;
      break;
    }
  }

  return NULL;
}

// gets module where address falls into instrumented code buffer
ModuleInfo *TinyInst::GetModuleFromInstrumented(size_t address) {
  for (auto iter = instrumented_modules.begin(); iter != instrumented_modules.end(); iter++) {
    ModuleInfo *cur_module = *iter;
    if (!cur_module->loaded) continue;
    if (!cur_module->instrumented) continue;
    size_t base = (size_t)cur_module->instrumented_code_remote;
    if (address >= base &&
        (address < base + cur_module->instrumented_code_allocated ||
         (cur_module->instrumented_code_cold_end &&
          address >= base + cur_module->instrumented_code_cold_end &&
          address < base + cur_module->instrumented_code_size))) {
      return cur_module;
    }
  }

  return NULL;
}

TinyInst::PatchModuleEntriesValue TinyInst::EffectivePatchModuleEntries(
    const ModuleInfo *module) const {
  if (module && module->disable_patch_module_entries) {
    return PatchModuleEntriesValue::OFF;
  }
  return patch_module_entries;
}

void TinyInst::OnCrashed(Exception *exception_record) {
  // clear known entries on crash
  for (auto module : instrumented_modules) {
    module->entry_offsets.clear();
  }
  
  char *address = (char *)exception_record->ip;

  printf("Exception at address %p\n", static_cast<void*>(address));
  if (exception_record->type == ACCESS_VIOLATION) {
    // printf("Access type: %d\n", (int)exception_record->ExceptionInformation[0]);
    printf("Access address: %p\n", exception_record->access_address);
  }

  ModuleInfo *module = GetModuleFromInstrumented((size_t)address);
  if (!module) return;

  printf("Exception in instrumented module %s %p\n", module->module_name.c_str(), module->module_header);
  size_t offset = (size_t)address - (size_t)module->instrumented_code_remote;
  if (exception_record->module_name.empty()) {
    exception_record->module_name = module->module_name;
    exception_record->module_offset = offset;
  }

  if(full_address_map && !module->address_map.empty()) {
    auto iter = module->address_map.upper_bound((size_t)address);
    if(iter != module->address_map.begin()) {
      --iter;
      printf("Original exception address (could be incorrect): %p\n", (void *)iter->second);
      if (iter->second >= (size_t)module->module_header) {
        exception_record->module_offset = iter->second - (size_t)module->module_header;
      }
    }
  }
  
  printf("Code before:\n");
  size_t offset_from;
  if (offset < 10) offset_from = 0;
  else offset_from = offset - 10;
  for (size_t i = offset_from; i < offset; i++) {
    printf("%02x ", (unsigned char)(module->instrumented_code_local[i]));
  }
  printf("\n");
  printf("Code after:\n");
  size_t offset_to = offset + 0x10;
  if (offset_to > module->instrumented_code_size)
    offset_to = module->instrumented_code_size;
  for (size_t i = offset; i < offset_to; i++) {
    printf("%02x ", (unsigned char)(module->instrumented_code_local[i]));
  }
  printf("\n");

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  // Auto-detect and recover from GUARD_CF / .rdata pointer-patching faults inside
  // TinyInst's instrumented code cache when -patch_module_entries was not forced.
  last_crash_patched_module = NULL;
  if (!patch_module_entries_explicit &&
      (EffectivePatchModuleEntries(module) & PatchModuleEntriesValue::DATA) &&
      exception_record->type == ACCESS_VIOLATION) {
    last_crash_patched_module = module;
    size_t acc = (size_t)exception_record->access_address;
    bool is_non_canonical = (acc == (size_t)-1);
    bool is_trampoline_fault = false;
    if (offset + 6 <= module->instrumented_code_size) {
      const unsigned char *p = (const unsigned char *)&module->instrumented_code_local[offset];
      if (p[0] == 0xff && p[1] == 0x25) {
        is_trampoline_fault = true;
      }
    }
    bool should_disable = is_non_canonical || is_trampoline_fault;
    if (!should_disable && !module->patched_entries_this_run.empty() && acc < 0x1000) {
      if (++module->patched_entry_crash_count >= 3) {
        should_disable = true;
      }
    }
    if (should_disable) {
      module->disable_patch_module_entries = true;
      instrumentation_recovered_on_crash = true;
      last_crash_patched_module = NULL;
      module->entry_offsets.clear();
      module->patched_entries_this_run.clear();
      module->data_ptr_slots.clear();
      module->ext_iat_slots.clear();
      module->ext_delay_ranges.clear();
      module->data_ptr_slots_ready = false;
      printf("[TinyInst] Auto-disabled patch_module_entries for %s after instrumented-cache/CFG fault (access=%p)\n",
             module->module_name.c_str(), exception_record->access_address);
    }
  }
#endif
}

bool TinyInst::NotifyFlakyCrash() {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  ModuleInfo *module = last_crash_patched_module;
  last_crash_patched_module = NULL;
  if (!module || patch_module_entries_explicit) return false;
  if (!(EffectivePatchModuleEntries(module) & PatchModuleEntriesValue::DATA)) return false;

  module->disable_patch_module_entries = true;
  module->entry_offsets.clear();
  module->patched_entries_this_run.clear();
  module->data_ptr_slots.clear();
  module->ext_iat_slots.clear();
  module->ext_delay_ranges.clear();
  module->data_ptr_slots_ready = false;
  printf("[TinyInst] Auto-disabled patch_module_entries for %s after flaky instrumented crash\n",
         module->module_name.c_str());
  return true;
#else
  return false;
#endif
}

// gets the address in the instrumented code corresponding to
// address in the original module
size_t TinyInst::GetTranslatedAddress(ModuleInfo *module, size_t address) {
  uint32_t offset = (uint32_t)(address - (size_t)module->min_address);
  uint32_t translated_offset;

  if (!GetRegion(module, address)) return address;

  auto iter = module->basic_blocks.find(offset);
  if (iter == module->basic_blocks.end()) {
    TranslateBasicBlockRecursive((char *)address, module);

    iter = module->basic_blocks.find(offset);
    if (iter == module->basic_blocks.end()) {
      FATAL("Can't find translated basic block");
    }
  }

  translated_offset = iter->second;

  return (size_t)module->instrumented_code_remote + translated_offset;
}

size_t TinyInst::GetTranslatedAddress(size_t address) {
  ModuleInfo *module = GetModule(address);
  if (!module) return address;
  if (!module->instrumented) return address;
  return GetTranslatedAddress(module, address);
}

// checks if address falls into one of the instrumented modules
// and if so, redirects execution to the translated code
bool TinyInst::TryExecuteInstrumented(char *address) {
  ModuleInfo *module = GetModule((size_t)address);

  if (!module) return false;
  if (!GetRegion(module, (size_t)address)) return false;

  if (trace_module_entries) {
    printf("TRACE: Entered module %s at address %p, offset %zx\n",
           module->module_name.c_str(), static_cast<void*>(address),
           (size_t)address - (size_t)module->module_header );
  }
  const PatchModuleEntriesValue eff_pme = EffectivePatchModuleEntries(module);
  if (eff_pme) {
    size_t entry_offset = (size_t)address - module->min_address;
    module->entry_offsets.insert(entry_offset);
  }

  size_t translated_address = GetTranslatedAddress(module, (size_t)address);

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  if ((eff_pme & PatchModuleEntriesValue::DATA) &&
      !HasEdgeInstrumentation() &&
      module->data_ptr_slots_ready) {
    uint32_t entry_rva = (uint32_t)((size_t)address - module->min_address);
    if (module->patched_entries_this_run.insert(entry_rva).second) {
      size_t orig_val = (size_t)address;
      auto slot_it = module->data_ptr_slots.find(entry_rva);
      if (slot_it != module->data_ptr_slots.end()) {
        for (uint32_t slot_rva : slot_it->second) {
          void *slot_addr = (void *)(module->min_address + slot_rva);
          size_t cur_val = 0;
          RemoteRead(slot_addr, &cur_val, child_ptr_size);
          if (cur_val == orig_val) {
            RemoteWrite(slot_addr, &translated_address, child_ptr_size);
          }
        }
      }
      auto ext_it = module->ext_iat_slots.find(entry_rva);
      if (ext_it != module->ext_iat_slots.end()) {
        for (size_t slot_va : ext_it->second) {
          void *slot_addr = (void *)slot_va;
          size_t cur_val = 0;
          if (TryRemoteRead(slot_addr, &cur_val, child_ptr_size) && cur_val == orig_val) {
            RemoteWrite(slot_addr, &translated_address, child_ptr_size);
          }
        }
      }
      if (!module->ext_delay_ranges.empty()) {
        std::vector<unsigned char> delay_buf;
        for (const auto &dr : module->ext_delay_ranges) {
          delay_buf.resize(dr.second);
          if (!TryRemoteRead((void *)dr.first, delay_buf.data(), dr.second)) continue;
          for (size_t off = 0; off + child_ptr_size <= dr.second; off += child_ptr_size) {
            size_t cur_val = (child_ptr_size == 8)
                                 ? (size_t)(*(const uint64_t *)(delay_buf.data() + off))
                                 : (size_t)(*(const uint32_t *)(delay_buf.data() + off));
            if (cur_val == orig_val) {
              RemoteWrite((void *)(dr.first + off), &translated_address, child_ptr_size);
            }
          }
        }
      }
    }
  }
#endif

  OnModuleEntered(module, (size_t)address);

  translated_address = unwind_generator->MaybeRedirectExecution(module, translated_address);

  SetRegister(ARCH_PC, translated_address);

  return true;
}

void TinyInst::OnReturnAddress(ModuleInfo *module, size_t original_address, size_t translated_address) {
  unwind_generator->OnReturnAddress(module, original_address, translated_address);
}

void TinyInst::OnModuleInstrumented(ModuleInfo* module) {
  unwind_generator->OnModuleInstrumented(module);
  
  for (auto iter = hooks.begin(); iter != hooks.end(); iter++) {
    Hook *hook = *iter;
    if((hook->GetModuleName() == std::string("*")) || (hook->GetModuleName() == module->module_name)) {
      size_t address = 0;
      if(!hook->GetFunctionName().empty()) {
        address = (size_t)GetSymbolAddress(module->module_header, hook->GetFunctionName().c_str());
      } else if(hook->GetFunctionOffset()) {
        address = (size_t)(module->module_header) + hook->GetFunctionOffset();
      } else {
        FATAL("Hook specifies neither function name nor offset");
      }
      if(address) {
        resolved_hooks[address] = hook;
      } else if (hook->GetModuleName() != std::string("*")) {
        WARN("Could not resolve function %s in module %s", hook->GetFunctionName().c_str(), hook->GetModuleName().c_str());
      }
    }
  }
}

void TinyInst::OnModuleUninstrumented(ModuleInfo* module) {
  unwind_generator->OnModuleUninstrumented(module);
}

// clears all instrumentation data from module locally
// and if clear_remote_data is set, also in the remote process
void TinyInst::ClearInstrumentation(ModuleInfo *module) {
  if (module->jit_shared) {
#if (defined(WIN32) || defined(_WIN32) || defined(__WIN32)) && !defined(ARM64)
    RemoteFreeShared(module->instrumented_code_local,
                     module->instrumented_code_shm_handle,
                     IsTargetAlive() ? module->instrumented_code_remote : NULL,
                     module->instrumented_code_size);
#endif
    module->instrumented_code_local = NULL;
    module->instrumented_code_remote = NULL;
    module->instrumented_code_shm_handle = NULL;
    module->jit_shared = false;
  } else if (module->instrumented_code_remote) {
    RemoteFree(module->instrumented_code_remote,
               module->instrumented_code_size);
    module->instrumented_code_remote = NULL;
  }
  module->ClearInstrumentation();
  OnModuleUninstrumented(module);
  ClearCrossModuleLinks(module);
}

void TinyInst::InstrumentAddressRange(const char *name,
                                      size_t min_address,
                                      size_t max_address)
{
  ModuleInfo *module = GetModuleByName(name);
  if(!module) {
    module = new ModuleInfo();
    module->module_name = name;
    module->module_header = NULL;
    instrumented_modules.push_back(module);
  }
  
  module->loaded = true;
  module->min_address = min_address;
  module->max_address = max_address;

  InstrumentModule(module);
}


void TinyInst::InstrumentModule(ModuleInfo *module) {
  if (instrumentation_disabled) return;

  // if the module was previously instrumented
  // just reuse the same data
  if (persist_instrumentation_data && module->instrumented) {
    printf("Module %s already instrumented, "
           "reusing instrumentation data\n",
           module->module_name.c_str());
    if (module->do_protect) {
      ProtectCodeRanges(&module->executable_ranges);
    }
    FixCrossModuleLinks(module);
    return;
  }
  
  size_t image_size = module->max_address - module->min_address;
  bool code_patching = (patch_module_entries & PatchModuleEntriesValue::CODE) != 0;
#ifdef _WIN64
  module->warbird_ntqsi_iat_addr =
      module->module_header ? FindWarbirdNtQuerySystemInformationIAT(module->module_header) : 0;
#endif
  bool can_use_cache = (!code_patching) &&
                       (module->warbird_ntqsi_iat_addr == 0) &&
                       (!module->cached_code_ranges.empty()) &&
                       (module->cached_min_address == module->min_address) &&
                       (module->cached_image_size == image_size);
  if (can_use_cache) {
    module->executable_ranges.clear();
    module->code_size = 0;
    for (auto &cr : module->cached_code_ranges) {
      AddressRange r;
      r.from = module->min_address + cr.rva_from;
      r.to = module->min_address + cr.rva_to;
      r.data = cr.data.data();
      module->executable_ranges.push_back(r);
      module->code_size += (r.to - r.from);
    }
    module->using_cached_code_ranges = true;
    if (module->do_protect) {
      ProtectCodeRanges(&module->executable_ranges);
    }
  } else {
    module->using_cached_code_ranges = false;
    ExtractCodeRanges(module->module_header,
                      module->min_address,
                      module->max_address,
                      &module->executable_ranges,
                      &module->code_size,
                      module->do_protect);
    if (!code_patching && !module->executable_ranges.empty()) {
      module->cached_min_address = module->min_address;
      module->cached_image_size = image_size;
      module->cached_code_ranges.clear();
      module->data_ptr_slots.clear();
      module->data_ptr_slots_ready = false;
      module->cached_code_ranges.reserve(module->executable_ranges.size());
      for (const auto &r : module->executable_ranges) {
        CachedCodeRange cr;
        cr.rva_from = r.from - module->min_address;
        cr.rva_to = r.to - module->min_address;
        size_t sz = r.to - r.from;
        cr.data.resize(sz);
        memcpy(cr.data.data(), r.data, sz);
        module->cached_code_ranges.push_back(std::move(cr));
      }
    }
  }

  // allocate buffer for instrumented code
  module->instrumented_code_size = module->code_size * CODE_SIZE_MULTIPLIER;
  if ((indirect_instrumentation_mode == II_GLOBAL) ||
      (indirect_instrumentation_mode == II_AUTO))
  {
#ifndef ARM64
    if (child_ptr_size == 8) {
      module->instrumented_code_size += 2 * child_ptr_size * JUMPTABLE_SIZE + 128;
    } else {
      module->instrumented_code_size += child_ptr_size * JUMPTABLE_SIZE;
    }
#else
    module->instrumented_code_size += child_ptr_size * JUMPTABLE_SIZE;
#endif
  }

  module->instrumented_code_allocated = 0;
  module->instrumented_code_cold_end = module->instrumented_code_size;
  module->jit_rwx = false;
  module->jit_shared = false;
  module->instrumented_code_local = NULL;
  module->instrumented_code_remote = NULL;
  module->instrumented_code_shm_handle = NULL;

#if (defined(WIN32) || defined(_WIN32) || defined(__WIN32)) && !defined(ARM64)
  {
    void *local_buf = NULL;
    void *shm_handle = NULL;
    module->instrumented_code_remote = (char *)RemoteAllocateSharedNear(
        (uint64_t)module->min_address,
        (uint64_t)module->max_address,
        module->instrumented_code_size,
        READEXECUTE,
        &local_buf,
        &shm_handle);
    if (module->instrumented_code_remote) {
      module->instrumented_code_local = (char *)local_buf;
      module->instrumented_code_shm_handle = shm_handle;
      module->jit_shared = true;
      module->jit_rwx = true;
    }
  }
#endif

  if (!module->jit_shared) {
    module->instrumented_code_local =
      (char *)malloc(module->instrumented_code_size);
    if (!module->instrumented_code_local) {
      FATAL("Error allocating local code buffer\n");
    }

    MemoryProtection code_prot = rwx_jit ? READWRITEEXECUTE : READEXECUTE;
    module->instrumented_code_remote =
#ifdef ARM64
      (char *)RemoteAllocate(module->instrumented_code_size,
                             code_prot);
#else
      (char *)RemoteAllocateNear((uint64_t)module->min_address,
                                 (uint64_t)module->max_address,
                                 module->instrumented_code_size,
                                 code_prot);
#endif
    if (module->instrumented_code_remote && rwx_jit) {
      module->jit_rwx = true;
    } else if (!module->instrumented_code_remote && rwx_jit) {
#ifdef ARM64
      module->instrumented_code_remote =
          (char *)RemoteAllocate(module->instrumented_code_size, READEXECUTE);
#else
      module->instrumented_code_remote =
          (char *)RemoteAllocateNear((uint64_t)module->min_address,
                                     (uint64_t)module->max_address,
                                     module->instrumented_code_size,
                                     READEXECUTE);
#endif
    }
  }

  if (!module->instrumented_code_remote) {
#ifdef __APPLE__
    FATAL("Error allocating remote code buffer. Please retry with -unmap_unused_pages.\n");
#else
    FATAL("Error allocating remote code buffer\n");
#endif
  }

  if ((indirect_instrumentation_mode == II_GLOBAL) ||
      (indirect_instrumentation_mode == II_AUTO))
  {
    InitGlobalJumptable(module);
  }

#ifdef _WIN64
  if (module->warbird_ntqsi_iat_addr != 0 && child_ptr_size == 8) {
    module->warbird_initial_ranges.clear();
    module->warbird_initial_ranges.reserve(module->executable_ranges.size());
    for (const auto &range : module->executable_ranges) {
      size_t range_sz = (range.to > range.from && range.data) ? (range.to - range.from) : 0;
      std::vector<char> copy_buf(range_sz);
      if (range_sz > 0) {
        memcpy(copy_buf.data(), range.data, range_sz);
      }
      module->warbird_initial_ranges.push_back(std::move(copy_buf));
    }
    size_t tramp_start = module->instrumented_code_allocated;
    size_t remote_base = (size_t)module->instrumented_code_remote;
    int64_t jmp_disp = (int64_t)module->warbird_ntqsi_iat_addr - (int64_t)(remote_base + tramp_start + 14);
    int64_t call_disp = (int64_t)module->warbird_ntqsi_iat_addr - (int64_t)(remote_base + tramp_start + 25);
    if (llabs(jmp_disp) <= 0x7FFFFFFF && llabs(call_disp) <= 0x7FFFFFFF) {
      unsigned char tramp[31] = {
        0x81, 0xF9, 0xB9, 0x00, 0x00, 0x00,             // cmp ecx, 0xB9
        0x74, 0x06,                                     // je +6
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,             // jmp qword ptr [rip + jmp_disp]
        0xCC,                                           // int3 (warbird_entry_bp)
        0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 0x28
        0xFF, 0x15, 0x00, 0x00, 0x00, 0x00,             // call qword ptr [rip + call_disp]
        0x48, 0x83, 0xC4, 0x28,                         // add rsp, 0x28
        0xCC,                                           // int3 (warbird_exit_bp)
        0xC3                                            // ret
      };
      int32_t jmp_disp32 = (int32_t)jmp_disp;
      int32_t call_disp32 = (int32_t)call_disp;
      memcpy(tramp + 10, &jmp_disp32, 4);
      memcpy(tramp + 21, &call_disp32, 4);
      WriteCode(module, tramp, sizeof(tramp));
      CommitCode(module, tramp_start, sizeof(tramp));
      module->warbird_trampoline_offset = tramp_start;
      module->warbird_entry_bp = remote_base + tramp_start + 14;
      module->warbird_exit_bp = remote_base + tramp_start + 29;
    }
  }
#endif

  module->instrumented = true;
  FixCrossModuleLinks(module);

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  if (module->module_header) {
    GetReadOnlyIAT(module->module_header, &module->iat_min, &module->iat_max, &module->iat_data);
  }
#endif

  printf("Instrumented module %s, code size: %zd\n",
         module->module_name.c_str(), module->code_size);

  OnModuleInstrumented(module);

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  const PatchModuleEntriesValue eff_pme = EffectivePatchModuleEntries(module);
  if ((eff_pme & PatchModuleEntriesValue::DATA) &&
      !HasEdgeInstrumentation() &&
      !module->data_ptr_slots_ready) {
    module->data_ptr_slots_ready = IndexModuleDataPointers(
        module->min_address, module->max_address,
        module->executable_ranges, &module->data_ptr_slots);
  }
  if ((eff_pme & PatchModuleEntriesValue::DATA) &&
      !HasEdgeInstrumentation()) {
    IndexExternalModuleIATs(
        module->min_address, module->max_address,
        module->executable_ranges, &module->ext_iat_slots, &module->ext_delay_ranges);
  }
#endif

  if (EffectivePatchModuleEntries(module)) PatchModuleEntries(module);

  // Pre-translate and pre-populate global jumptables for previously seen
  // intra-module indirect targets to eliminate INT3 storms after restarts.
  if ((indirect_instrumentation_mode == II_GLOBAL ||
       indirect_instrumentation_mode == II_AUTO) &&
      module->warbird_ntqsi_iat_addr == 0 &&
      (!module->known_indirect_rvas.empty() || !module->known_icall_rvas.empty())) {
    IndirectBreakpoinInfo empty_bp = {};
    auto prefill = [&](const std::unordered_set<uint32_t> &rvas,
                       size_t table_base,
                       bool preserve_flags) {
      if (!table_base) return;
      for (uint32_t rva : rvas) {
        size_t orig = module->min_address + rva;
        if (!GetRegion(module, orig)) continue;
        size_t trans = GetTranslatedAddress(module, orig);
#ifdef ARM64
        size_t list_head_offset = table_base +
            (orig & ((JUMPTABLE_SIZE - 1) * child_ptr_size));
#else
        size_t list_head_offset = (child_ptr_size == 8)
            ? (table_base + (((orig ^ (orig >> 12)) & (JUMPTABLE_SIZE - 1)) * 8))
            : (table_base + (orig & ((JUMPTABLE_SIZE - 1) * child_ptr_size)));
#endif
        AddTranslatedJump(module, module, orig, trans, list_head_offset,
                          empty_bp, true, preserve_flags);
      }
    };
    prefill(module->known_indirect_rvas, module->jumptable_offset, true);
    prefill(module->known_icall_rvas, module->jumptable_icall_offset, false);
  }
}

void TinyInst::PatchPointersLocal(char* buf, size_t size, std::unordered_map<size_t, size_t>& search_replace, bool commit_code, ModuleInfo* module) {
  if (child_ptr_size == 4) {
    PatchPointersLocalT<uint32_t>(buf, size, search_replace, commit_code, module);
  } else {
    PatchPointersLocalT<uint64_t>(buf, size, search_replace, commit_code, module);
  }
}

template<typename T>
void TinyInst::PatchPointersLocalT(char* buf, size_t size, std::unordered_map<size_t, size_t>& search_replace, bool commit_code, ModuleInfo* module) {
  size -= child_ptr_size - 1;
  for (size_t i = 0; i < size; i++) {
    T ptr = *(T*)(buf);
    auto iter = search_replace.find(ptr);
    if (iter != search_replace.end()) {
      // printf("patching entry %zx at address %zx\n", (size_t)ptr, (size_t)buf);
      // if (commit_code) printf("The address is in translated code\n");
      T fixed_ptr = (T)iter->second;
      *(T*)(buf) = fixed_ptr;
      if (commit_code) {
        CommitCode(module, i, child_ptr_size);
      }
    }
    buf += 1;
  }
}

void TinyInst::PatchModuleEntries(ModuleInfo* module) {
  const PatchModuleEntriesValue eff_pme = EffectivePatchModuleEntries(module);
  if (!eff_pme) return;

  if (module->entry_offsets.empty()) return;

  std::unordered_map<size_t, size_t> search_replace;
  for (size_t offset : module->entry_offsets) {
    size_t original_address = offset + module->min_address;
    size_t translated_address = GetTranslatedAddress(module, original_address);
    search_replace[original_address] = translated_address;
  }

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)

  // patching exception handler addresses on x86 windows
  // interferes with SafeSEH. A simple way around it for now
  // is to simply remove exception handlers from the list
  // of entrypoints
  std::unordered_set<size_t> exception_handlers;
  GetExceptionHandlers(module->min_address, exception_handlers);
  for (size_t handler : exception_handlers) {
    auto iter = search_replace.find(handler);
    if (iter != search_replace.end()) {
      // printf("Removing exception handler %zx from list of entrypoints to patch\n", handler);
      search_replace.erase(iter);
    }
  }

  // since at this point, we already read the code and the target can't
  // execute it anymore, patching the entire library in the remote
  // process is equivalent to patching data only
  if (eff_pme & PatchModuleEntriesValue::DATA) {
    if (module->data_ptr_slots_ready) {
      for (const auto& kv : search_replace) {
        uint32_t entry_rva = (uint32_t)(kv.first - module->min_address);
        module->patched_entries_this_run.insert(entry_rva);
        auto slot_it = module->data_ptr_slots.find(entry_rva);
        if (slot_it != module->data_ptr_slots.end()) {
          for (uint32_t slot_rva : slot_it->second) {
            void *slot_addr = (void *)(module->min_address + slot_rva);
            size_t cur_val = 0;
            RemoteRead(slot_addr, &cur_val, child_ptr_size);
            if (cur_val == kv.first) {
              size_t fixed = kv.second;
              RemoteWrite(slot_addr, &fixed, child_ptr_size);
            }
          }
        }
        auto ext_it = module->ext_iat_slots.find(entry_rva);
        if (ext_it != module->ext_iat_slots.end()) {
          for (size_t slot_va : ext_it->second) {
            void *slot_addr = (void *)slot_va;
            size_t cur_val = 0;
            if (TryRemoteRead(slot_addr, &cur_val, child_ptr_size) && cur_val == kv.first) {
              size_t fixed = kv.second;
              RemoteWrite(slot_addr, &fixed, child_ptr_size);
            }
          }
        }
      }
    } else {
      PatchPointersRemote(module->min_address, module->max_address, search_replace);
    }
  }

#elif defined(__APPLE__)
  if (eff_pme & PatchModuleEntriesValue::DATA) {
    PatchPointersRemote(module->module_header,search_replace);
  }
#endif

  if (eff_pme & PatchModuleEntriesValue::CODE) {
    // we need to patch the local copy as the code has been
    // copied to TinyInst process alredy
    for (AddressRange& range : module->executable_ranges) {
      PatchPointersLocal(range.data, (range.to - range.from), search_replace, false, NULL);
    }
    // some of that code could have been translated already
    // while translating entrypoints themselves
    PatchPointersLocal(module->instrumented_code_local, module->instrumented_code_allocated, search_replace, true, module);
  }

}

// walks the list of modules and instruments
// all loaded so far
void TinyInst::InstrumentAllLoadedModules() {
  for (auto iter = instrumented_modules.begin();
       iter != instrumented_modules.end(); iter++) {
    ModuleInfo *cur_module = *iter;
    if (cur_module->module_header && cur_module->max_address) {
      if (!cur_module->loaded) continue;
      InstrumentModule(cur_module);
    }
  }
}

// should we instrument coverage for this module
ModuleInfo *TinyInst::IsInstrumentModule(char *module_name) {
  for (auto iter = instrumented_modules.begin();
       iter != instrumented_modules.end(); iter++)
  {
    ModuleInfo *cur_module = *iter;
    if (_stricmp(module_name, cur_module->module_name.c_str()) == 0) {
      return cur_module;
    }
  }
  return NULL;
}

void TinyInst::OnInstrumentModuleLoaded(void *module, ModuleInfo *target_module) {
  if (target_module->instrumented &&
      target_module->module_header &&
      (target_module->module_header != (void *)module))
  {
    WARN("Skipping re-instrumentation of duplicate module %s.", target_module->module_name.c_str());
    return;
  }

  target_module->module_header = (void *)module;
  GetImageSize(target_module->module_header,
               &target_module->min_address,
               &target_module->max_address);
  target_module->loaded = true;

  if(instrument_modules_on_load) {
    InstrumentModule(target_module);
  } else if (target_function_defined) {
    if (target_reached) InstrumentModule(target_module);
  } else if (child_entrypoint_reached) {
    InstrumentModule(target_module);
  }
}

// called when a potentially interesting module gets loaded
void TinyInst::OnModuleLoaded(void *module, char *module_name) {
  Debugger::OnModuleLoaded(module, module_name);

  unwind_generator->OnModuleLoaded(module, module_name);
  
  ModuleInfo *instrument_module = IsInstrumentModule(module_name);
  if (instrument_module) {
    OnInstrumentModuleLoaded(module, instrument_module);
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  } else if ((patch_module_entries & PatchModuleEntriesValue::DATA) &&
             !HasEdgeInstrumentation()) {
    for (ModuleInfo *im : instrumented_modules) {
      if (!im->instrumented || !im->max_address) continue;
      if (!(EffectivePatchModuleEntries(im) & PatchModuleEntriesValue::DATA)) continue;
      std::unordered_map<uint32_t, std::vector<size_t>> new_slots;
      IndexSingleExternalModuleIAT(module, im->min_address, im->max_address,
                                   im->executable_ranges, &new_slots, &im->ext_delay_ranges);
      for (auto &kv : new_slots) {
        auto &dst = im->ext_iat_slots[kv.first];
        dst.insert(dst.end(), kv.second.begin(), kv.second.end());
        if (im->patched_entries_this_run.find(kv.first) != im->patched_entries_this_run.end()) {
          auto bb_it = im->basic_blocks.find(kv.first);
          if (bb_it != im->basic_blocks.end()) {
            size_t orig_val = im->min_address + kv.first;
            size_t trans_val = (size_t)im->instrumented_code_remote + bb_it->second;
            for (size_t slot_va : kv.second) {
              size_t cur_val = 0;
              RemoteRead((void *)slot_va, &cur_val, child_ptr_size);
              if (cur_val == orig_val) {
                RemoteWrite((void *)slot_va, &trans_val, child_ptr_size);
              }
            }
          }
        }
      }
    }
#endif
  }
}

// called when a potentialy interesting module gets loaded
void TinyInst::OnModuleUnloaded(void *module) {
  Debugger::OnModuleUnloaded(module);

  for (auto iter = instrumented_modules.begin();
       iter != instrumented_modules.end(); iter++)
  {
    ModuleInfo *cur_module = *iter;
    if (cur_module->module_header == (void *)module) {
      cur_module->loaded = false;
      if (!persist_instrumentation_data) {
        ClearInstrumentation(cur_module);
      }
      InvalidateCrossModuleLinks(cur_module);
    }
  }
}

void TinyInst::OnTargetMethodReached() {
  Debugger::OnTargetMethodReached();

  if (target_function_defined && !instrument_modules_on_load) InstrumentAllLoadedModules();
}

void TinyInst::OnEntrypoint() {
  Debugger::OnEntrypoint();

  if(!target_function_defined && !instrument_modules_on_load) InstrumentAllLoadedModules();
}


bool TinyInst::OnException(Exception *exception_record) {
  switch (exception_record->type)
  {
  case BREAKPOINT:
    if (HandleBreakpoint(exception_record->ip)) {
      return true;
    }
    break;
  case ACCESS_VIOLATION:
    if (exception_record->maybe_execute_violation) {
      // possibly we are trying to executed code in an instrumented module
      if (TryExecuteInstrumented((char *)exception_record->access_address)) {
        return true;
      }
    }
    break;
  default:
    break;
  }

  return false;
}

void TinyInst::OnProcessCreated() {
  Debugger::OnProcessCreated();

  if ((child_ptr_size == 4) && unwind_generator->Is64BitOnly()) {
    if (generate_unwind_explicit) {
      WARN("generate_unwind used with 32-bit process. Disabling.");
    }
    delete unwind_generator;
    unwind_generator = new UnwindGenerator(*this);
  }
}

void TinyInst::OnProcessExit() {
  Debugger::OnProcessExit();

  // clear all instrumentation data
  for (auto iter = instrumented_modules.begin();
       iter != instrumented_modules.end(); iter++)
  {
    ModuleInfo *cur_module = *iter;
    cur_module->loaded = false;
#if (defined(WIN32) || defined(_WIN32) || defined(__WIN32)) && !defined(ARM64)
    if (cur_module->jit_shared) {
      RemoteFreeShared(cur_module->instrumented_code_local,
                       cur_module->instrumented_code_shm_handle,
                       NULL,
                       cur_module->instrumented_code_size);
      cur_module->instrumented_code_local = NULL;
      cur_module->instrumented_code_remote = NULL;
      cur_module->instrumented_code_shm_handle = NULL;
      cur_module->jit_shared = false;
    }
#endif
    cur_module->ClearInstrumentation();
    OnModuleUninstrumented(cur_module);
  }
  // clear cross-module links
  ClearCrossModuleLinks();
  
  resolved_hooks.clear();
  for (auto iter = hooks.begin(); iter != hooks.end(); iter++) {
    (*iter)->OnProcessExit();
  }
}

void TinyInst::RegisterHook(Hook *hook) {
  hooks.push_back(hook);
}

InstructionResult TinyInst::InstrumentInstruction(ModuleInfo *module,
                                        Instruction& inst,
                                        size_t bb_address,
                                        size_t instruction_address)
{
  if(!resolved_hooks.empty()) {
    auto iter = resolved_hooks.find(instruction_address);
    if(iter != resolved_hooks.end()) {
      Hook *hook = iter->second;
      printf("Hooking function %s in module %s\n",
             hook->GetFunctionName().c_str(),
             module->module_name.c_str());
      hook->SetTinyInst(this);
      hook->SetAssembler(assembler_);
      return hook->InstrumentFunction(module, instruction_address);
    }
  }
  
  return INST_NOTHANDLED;
}

void TinyInst::AddInstrumentedModule(char* name, bool do_protect) {
  std::string module_name = name;
  for(auto iter=instrumented_modules.begin(); iter!=instrumented_modules.end(); iter++) {
    if((*iter)->module_name == module_name) {
      FATAL("Duplicate instrumented modules, module %s is already being instrumented", name);
    }
  }
  ModuleInfo *new_module = new ModuleInfo();
  new_module->module_name = module_name;
  new_module->do_protect = do_protect;
  instrumented_modules.push_back(new_module);
}

// initializes instrumentation from command line options
void TinyInst::Init(int argc, char **argv) {
  // init the debugger first
  Debugger::Init(argc, argv);

#ifdef ARM64
  assembler_ = new Arm64Assembler(*this);
#else
  assembler_ = new X86Assembler(*this);
#endif
  assembler_->Init();

  instrumentation_disabled = false;

  instrument_modules_on_load = GetBinaryOption("-instrument_modules_on_load", argc, argv, false);
  patch_return_addresses = GetBinaryOption("-patch_return_addresses", argc, argv, false);
  instrument_cross_module_calls = GetBinaryOption("-instrument_cross_module_calls", argc, argv, true);
  persist_instrumentation_data = GetBinaryOption("-persist_instrumentation_data", argc, argv, true);

  trace_basic_blocks = GetBinaryOption("-trace_basic_blocks", argc, argv, false);
  trace_module_entries = GetBinaryOption("-trace_module_entries", argc, argv, false);
  
  full_address_map = GetBinaryOption("-full_address_map", argc, argv, false);

#if defined(ARM64) && defined(__APPLE__)
  page_extend_modules = GetBinaryOption("-page_extend_modules", argc, argv, true);
#else
  page_extend_modules = false;
#endif

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32) || defined(ARM64)
  sp_offset = 0;
#else
  // According to System V AMD64 ABI:
  // "For leaf-node functions a 128-byte space is stored just beneath
  // the stack pointer of the function. The space is called the red zone.
  // This zone will not be clobbered by any signal or interrupt handlers.
  // Compilers can thus utilize this zone to save local variables."
  // We set sp_offset to more than that just to be on the safe side.
  sp_offset = 256;
#endif
  
  sp_offset = GetIntOption("-stack_offset", argc, argv, sp_offset);

  std::list <char *> module_names;
  GetOptionAll("-instrument_module", argc, argv, &module_names);

#if defined(__APPLE__) && defined(ARM64)
  std::set <std::string> orig_uniq_mod_names;
  std::set <std::string> new_uniq_mod_names;
  if(page_extend_modules) {
    std::map<std::string, std::vector<std::string>> mod_grp =
      parse_dyld_map_file(find_dyld_map());

    if (mod_grp.empty()) {
      FATAL("Module group is expected to have entries.");
    }

    // Store modules, specified by user, in set for faster lookup.
    orig_uniq_mod_names.insert(module_names.begin(), module_names.end());

    // Generate list of additionally needed modules.
    for(auto* mod_name: module_names) {
      auto it = mod_grp.find(mod_name);
      if(it != mod_grp.end()) {
        for(const auto &m: it->second) {
          // Only add if not specified by user (to keep track of newly added
          // modules).
          if(orig_uniq_mod_names.count(m) == 0) {
            new_uniq_mod_names.insert(m);
          }
        }
      }
    }

    SAY("Additionally added modules to align to pages:\n");
    for (const auto &m : new_uniq_mod_names) {
      SAY("  %s\n", m.c_str());
      module_names.emplace_back((char*)m.c_str());
    }
  }
#endif

  for (const auto module_name: module_names) {
    AddInstrumentedModule(module_name, true);
    // SAY("--- %s\n", module_name);
  }
  
  std::list <char *> module_names_transitive;
  GetOptionAll("-instrument_transitive", argc, argv, &module_names_transitive);

  for (const auto module_name: module_names_transitive) {
    AddInstrumentedModule(module_name, false);
    // SAY("--- %s\n", module_name);
  }

  char *option;

  indirect_instrumentation_mode = II_AUTO;
  option = GetOption("-indirect_instrumentation", argc, argv);
  if (option) {
    if (strcmp(option, "none") == 0)
      indirect_instrumentation_mode = II_NONE;
    else if (strcmp(option, "local") == 0)
      indirect_instrumentation_mode = II_LOCAL;
    else if (strcmp(option, "global") == 0)
      indirect_instrumentation_mode = II_GLOBAL;
    else if (strcmp(option, "auto") == 0)
      indirect_instrumentation_mode = II_AUTO;
    else
      FATAL("Unknown indirect instrumentation mode");
  }

#if defined(_WIN64)
  patch_module_entries = PatchModuleEntriesValue::DATA;
#else
  patch_module_entries = PatchModuleEntriesValue::OFF;
#endif
  option = GetOption("-patch_module_entries", argc, argv);
  if (option) {
    patch_module_entries_explicit = true;
    if (strcmp(option, "off") == 0)
      patch_module_entries = PatchModuleEntriesValue::OFF;
    else if (strcmp(option, "data") == 0)
      patch_module_entries = PatchModuleEntriesValue::DATA;
    else if (strcmp(option, "code") == 0)
      patch_module_entries = PatchModuleEntriesValue::CODE;
    else if (strcmp(option, "all") == 0)
      patch_module_entries = PatchModuleEntriesValue::ALL;
    else
      FATAL("Unknown -patch_module_entries value");
  }

  generate_unwind_explicit = false;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) break;
    if (strcmp(argv[i], "-generate_unwind") == 0 ||
        strncmp(argv[i], "-generate_unwind=", 17) == 0) {
      generate_unwind_explicit = true;
      break;
    }
  }
#if defined(_WIN64)
  generate_unwind = GetBinaryOption("-generate_unwind", argc, argv, true);
#else
  generate_unwind = GetBinaryOption("-generate_unwind", argc, argv, false);
#endif
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  rwx_jit = GetBinaryOption("-rwx_jit", argc, argv, true);
#else
  rwx_jit = GetBinaryOption("-rwx_jit", argc, argv, false);
#endif

  // if patch_return_addresses is on, disable generate_unwind
  // regardless of the flag
  if (patch_return_addresses) generate_unwind = false;

  if (!generate_unwind) {
    unwind_generator = new UnwindGenerator(*this);
  } else {
#ifdef __APPLE__
    unwind_generator = new UnwindGeneratorMacOS(*this);
#elif defined(_WIN64)
    unwind_generator = new WinUnwindGenerator(*this);
#else
    WARN("Unwind generator not implemented for the current platform");
    unwind_generator = new UnwindGenerator(*this);
#endif
  }
  unwind_generator->Init(argc, argv);
}
