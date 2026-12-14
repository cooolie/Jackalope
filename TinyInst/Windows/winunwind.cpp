/*
Copyright 2021 Google LLC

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

#ifdef _WIN64

#include "winunwind.h"

WinUnwindData::~WinUnwindData() {
  for (auto pair : unwind_infos)
    delete pair.second;
}

FunctionInfo* WinUnwindData::LookupFunctionInfoForTranslate(size_t IP) {
  if (original_function_infos.empty()) return NULL;

  if (last_lookup_translate
    && (IP >= last_lookup_translate->function_start)
    && (IP < last_lookup_translate->function_end))
  {
    return last_lookup_translate;
  }

  last_lookup_translate = LookupFunctionInfoSlow(IP);
  return last_lookup_translate;
}

FunctionInfo* WinUnwindData::LookupFunctionInfoForOther(size_t IP) {
  if (original_function_infos.empty()) return NULL;

  if (last_lookup_other
    && (IP >= last_lookup_other->function_start)
    && (IP < last_lookup_other->function_end))
  {
    return last_lookup_other;
  }

  last_lookup_other = LookupFunctionInfoSlow(IP);
  return last_lookup_other;
}

FunctionInfo* WinUnwindData::LookupFunctionInfoSlow(size_t IP) {
  // binary search yay
  int m, L = 0, R = (int)(original_function_infos.size() - 1);
  while (L <= R) {
    m = (L + R) / 2;
    FunctionInfo* cur = &original_function_infos[m];
    if (IP >= cur->function_end) {
      L = m + 1;
    } else if (IP < cur->function_start) {
      R = m - 1;
    } else if ((IP >= cur->function_start) && (IP < cur->function_end)) {
      return cur;
    } else {
      return NULL;
    }
  }
  return NULL;
}


void WinUnwindData::DoTranslate(size_t original_address, size_t translated_address) {
  if (last_translated_entry && last_lookup_translate && 
      (original_address >= last_lookup_translate->function_start) &&
      (original_address < last_lookup_translate->function_end))
  {
    last_translated_entry->function_end = translated_address;
    return;
  }

  CommitLastTranslated();

  LookupFunctionInfoForTranslate(original_address);
  if (!last_lookup_translate) {
    return;
  }

  last_translated_entry = new FunctionInfo;
  *last_translated_entry = *last_lookup_translate;
  last_translated_entry->original_entry = last_lookup_translate;
  last_translated_entry->function_start = translated_address;
  last_translated_entry->function_end = translated_address;
}

void WinUnwindData::CommitLastTranslated() {
  if (last_translated_entry) {
    translated_infos.push_back(*last_translated_entry);
    delete last_translated_entry;
    last_translated_entry = NULL;
  }
}

void WinUnwindGenerator::OnModuleInstrumented(ModuleInfo* module) {
  if (tinyinst_.child_ptr_size == 4) {
    FATAL("-generate_unwind is unneeded (and thus incompatible) with 32-bit targets");
  }

  WinUnwindData* unwind_data = new WinUnwindData;
  module->unwind_data = unwind_data;

  size_t image_size = module->max_address - module->min_address;
  unwind_data->image_size = image_size;

  auto cache_it = unwind_cache.find(module->module_name);
  if (cache_it != unwind_cache.end() && cache_it->second.image_size == image_size) {
    const CachedUnwindModule& cm = cache_it->second;
    unwind_data->original_function_infos.resize(cm.funcs.size());
    for (size_t i = 0; i < cm.funcs.size(); i++) {
      const auto& cf = cm.funcs[i];
      FunctionInfo& fi = unwind_data->original_function_infos[i];
      fi.function_start = module->min_address + cf.start_rva;
      fi.function_end = module->min_address + cf.end_rva;
      fi.function_info_addr = module->min_address + cf.func_info_rva;
      fi.unwind_info_offset = cf.unwind_offset;
      fi.unwind_info = NULL;
      fi.original_entry = NULL;
    }
  } else {
    size_t hdr_size = image_size < 4096 ? image_size : 4096;
    std::vector<BYTE> hdr_buf(hdr_size);
    tinyinst_.RemoteRead((void *)module->min_address, hdr_buf.data(), hdr_size);

    DWORD exception_table_offset = 0;
    DWORD exception_table_size = 0;
    if (!GetExceptionTableOffsetAndSize((char*)hdr_buf.data(), &exception_table_offset, &exception_table_size)) {
      WARN("Error getting exception table for %s; skipping unwind generation for module\n",
           module->module_name.c_str());
      return;
    }
    if (exception_table_size == 0) {
      return;
    }
    if ((size_t)exception_table_offset + exception_table_size > image_size) {
      WARN("Exception table out of bounds for %s; skipping unwind generation for module\n",
           module->module_name.c_str());
      return;
    }
    if (exception_table_size % (3 * sizeof(DWORD))) {
      WARN("Incorrect exception table format for %s; skipping unwind generation for module\n",
           module->module_name.c_str());
      return;
    }

    size_t num_entries = exception_table_size / (3 * sizeof(DWORD));
    std::vector<DWORD> pdata(num_entries * 3);
    if (exception_table_size > 0) {
      tinyinst_.RemoteRead((void *)(module->min_address + exception_table_offset),
                           pdata.data(), exception_table_size);
    }

    CachedUnwindModule cm;
    cm.image_size = image_size;
    cm.funcs.reserve(num_entries);
    unwind_data->original_function_infos.reserve(num_entries);

    for (size_t i = 0; i < num_entries; i++) {
      uint32_t func_info_rva = exception_table_offset + (uint32_t)(i * 3 * sizeof(DWORD));
      DWORD function_start = pdata[i * 3 + 0];
      DWORD function_end = pdata[i * 3 + 1];
      DWORD unwind_info_offset = pdata[i * 3 + 2];

      if (function_start >= function_end) continue;

      FunctionInfo fi;
      fi.function_start = module->min_address + function_start;
      fi.function_end = module->min_address + function_end;
      fi.function_info_addr = module->min_address + func_info_rva;
      fi.unwind_info_offset = unwind_info_offset;
      fi.unwind_info = NULL;
      fi.original_entry = NULL;

      unwind_data->original_function_infos.push_back(fi);
      cm.funcs.push_back({function_start, function_end, func_info_rva, unwind_info_offset});
    }

    unwind_cache[module->module_name] = std::move(cm);
  }
}

UnwindInfo* WinUnwindGenerator::ReadUnwindInfoRemote(ModuleInfo* module, uint32_t unwind_info_offset) {
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  size_t image_size = unwind_data->image_size;

  auto iter = unwind_data->unwind_infos.find(unwind_info_offset);
  if (iter != unwind_data->unwind_infos.end()) {
    return iter->second;
  }

  uint32_t original_offset = unwind_info_offset;
  UnwindInfo* new_info = new UnwindInfo();
  unwind_data->unwind_infos[original_offset] = new_info;

  // need to loop here because of chained unwind infos
  int chain_depth = 0;
  while (1) {
    int indirection_depth = 0;
    while (unwind_info_offset & 1) {
      uint32_t rf_rva = unwind_info_offset & ~1u;
      if ((size_t)rf_rva + 3 * sizeof(DWORD) > image_size || ++indirection_depth > 16) {
        WARN("Invalid indirect RUNTIME_FUNCTION RVA 0x%x\n", unwind_info_offset);
        break;
      }
      DWORD next_offset = 0;
      tinyinst_.RemoteRead((void *)(module->min_address + rf_rva + 2 * sizeof(DWORD)),
                           &next_offset, sizeof(DWORD));
      unwind_info_offset = next_offset;
    }
    if ((unwind_info_offset & 1) || (size_t)unwind_info_offset + 4 > image_size || ++chain_depth > 32) {
      WARN("Out-of-bounds or cyclic UNWIND_INFO offset 0x%x\n", unwind_info_offset);
      break;
    }

    BYTE hdr[4];
    tinyinst_.RemoteRead((void *)(module->min_address + unwind_info_offset), hdr, sizeof(hdr));

    size_t handler_address = 0;
    size_t handler_data = 0;

    BYTE version_flags = hdr[0];
    BYTE version = version_flags & 7;
    BYTE flags = (version_flags & 0xF8) >> 3;
    if (version > 2) {
      WARN("Unknown UNWIND_INFO version\n");
      break;
    }

    BYTE num_unwind_codes = hdr[2];
    BYTE frame_register = hdr[3];

    size_t aligned_codes = (size_t)num_unwind_codes + (num_unwind_codes & 1);
    size_t codes_rva = (size_t)unwind_info_offset + 4;
    size_t tail_rva = codes_rva + sizeof(USHORT) * aligned_codes;
    size_t extra_bytes = 0;
    if (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) {
      extra_bytes = sizeof(DWORD);
    } else if (flags & UNW_FLAG_CHAININFO) {
      extra_bytes = 3 * sizeof(DWORD);
    }

    if (tail_rva + extra_bytes > image_size) {
      WARN("UNWIND_INFO out of bounds at 0x%x\n", unwind_info_offset);
      break;
    }

    size_t body_size = sizeof(USHORT) * aligned_codes + extra_bytes;
    BYTE body_stack[600];
    std::vector<BYTE> body_heap;
    BYTE* body = body_stack;
    if (body_size > sizeof(body_stack)) {
      body_heap.resize(body_size);
      body = body_heap.data();
    }
    if (body_size > 0) {
      tinyinst_.RemoteRead((void *)(module->min_address + codes_rva), body, body_size);
    }

    USHORT* codes = (USHORT*)body;
    for (int i = 0; i < num_unwind_codes; i++) {
      new_info->unwind_codes.push_back(codes[i]);
    }

    BYTE* tail = body + sizeof(USHORT) * aligned_codes;
    if (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) {
      DWORD handler_offset = *((DWORD*)tail);
      handler_address = module->min_address + handler_offset;
      handler_data = module->min_address + tail_rva + sizeof(DWORD);
      unwind_data->handlers.insert(handler_address);
    } else if (flags & UNW_FLAG_CHAININFO) {
      unwind_info_offset = *((DWORD*)(tail + 2 * sizeof(DWORD)));
      continue;
    }

    new_info->version_flags = version_flags;
    new_info->frame_register = frame_register;
    new_info->handler = handler_address;
    new_info->handler_data = handler_data;

    FixUnwindCodes(new_info);

    return new_info;
  }

  unwind_data->unwind_infos[original_offset] = NULL;
  delete new_info;
  return NULL;
}

int WinUnwindGenerator::GetExceptionTableOffsetAndSize(char* data, DWORD* offset, DWORD *size) {
  DWORD pe_offset;
  pe_offset = *((DWORD*)(data + 0x3C));
  char* pe = data + pe_offset;
  DWORD signature = *((DWORD*)pe);
  if (signature != 0x00004550) {
    return 0;
  }
  pe = pe + 0x18;
  WORD magic = *((WORD*)pe);
  if (magic == 0x10b) {
    *offset = *(DWORD*)(pe + 120);
    *size = *(DWORD*)(pe + 124);
  } else if (magic == 0x20b) {
    *offset = *(DWORD*)(pe + 136);
    *size = *(DWORD*)(pe + 140);
  } else {
    return 0;
  }

  return 1;
}

void WinUnwindGenerator::OnModuleUninstrumented(ModuleInfo* module) {
  delete module->unwind_data;
  module->unwind_data = NULL;
}

void WinUnwindGenerator::OnModuleLoaded(void* module, char* module_name) {
  if (!strcmp(module_name, "ntdll.dll") && !RtlAddFunctionTable_addr) {
    DWORD offset = tinyinst_.GetProcOffset((HMODULE)module, "RtlAddFunctionTable");
    if (!offset) {
      FATAL("Error locating RtlAddFunctionTable");
    }
    RtlAddFunctionTable_addr = (size_t)module + offset;
  }
}

void WinUnwindGenerator::WriteHandler(ModuleInfo* module, size_t original_handler) {
  WinUnwindData* data = (WinUnwindData*)module->unwind_data;

  auto iter = data->translated_handler_map.find(original_handler);
  if (iter != data->translated_handler_map.end()) {
    return;
  }

  size_t handler_address = tinyinst_.GetCurrentInstrumentedAddress(module);

  data->handler_start_breakpoints[handler_address] = original_handler;
  tinyinst_.assembler_->Breakpoint(module);

  unsigned char ret = 0xC3;
  tinyinst_.WriteCode(module, &ret, sizeof(ret));

  data->translated_handler_map[original_handler] = handler_address;
}

void WinUnwindGenerator::FixUnwindCodes(UnwindInfo* info) {
  // bump the version to at least 2
  if ((info->version_flags & 0x7) == 1) info->version_flags++;

  // remove the chain info flag
  info->version_flags &= 0xDF;

  info->prolog_size = 0;

  std::vector<USHORT> new_unwind_codes;

  // set the epilog size to 0
  new_unwind_codes.push_back(0x0600);
  new_unwind_codes.push_back(0x0600);

  size_t i = 0;
  while (i < info->unwind_codes.size()) {
    USHORT code = info->unwind_codes[i];

    // claar offset
    code &= 0xFF00;

    USHORT opcode = ((code & 0x0F00) >> 8);
    USHORT opinfo = (code >> 12);

    size_t extra = 0;
    bool skip = false;

    switch (opcode) {
    case 0: /* UWOP_PUSH_NONVOL */
      break;
    case 1: /* UWOP_ALLOC_LARGE */
      if (!opinfo) extra = 1;
      else extra = 2;
      break;
    case 2: /* UWOP_ALLOC_SMALL */
      break;
    case 3: /* UWOP_SET_FPREG */
      break;
    case 4: /* UWOP_SAVE_NONVOL */
      extra = 1;
      break;
    case 5: /* UWOP_SAVE_NONVOL_FAR */
      extra = 2;
      break;
    case 6: /* UWOP_EPILOG */
      skip = true; // we already added epilog
      extra = 1;
      break;
    case 7: /* UWOP_SPARE_CODE */
      extra = 2;
      break;
    case 8: /* UWOP_SAVE_XMM128 */
      extra = 1;
      break;
    case 9: /* UWOP_SAVE_XMM128_FAR */
      extra = 2;
      break;
    case 10: /* UWOP_PUSH_MACHFRAME */
      break;
    default:
      WARN("Unknown unwind opcode");
      break;
    }

    if(!skip) new_unwind_codes.push_back(code);
    i++;

    for (size_t j = 0; j < extra; j++) {
      if (i >= info->unwind_codes.size()) {
        WARN("Unknown or malformed unwind code format");
        break;
      }
      code = info->unwind_codes[i];
      if (!skip) new_unwind_codes.push_back(code);
      i++;
    }
  }

  info->unwind_codes = new_unwind_codes;
}

DWORD WinUnwindGenerator::WriteUnwindInfo(ModuleInfo* module, UnwindInfo* info) {
  WinUnwindData* data = (WinUnwindData*)module->unwind_data;

  DWORD offset = (DWORD)module->instrumented_code_allocated;

  // must be DWORD aligned
  if (offset % sizeof(DWORD)) {
    int padding_bytes = sizeof(DWORD) - (offset % sizeof(DWORD));
    char padding[] = { 0, 0, 0, 0 };
    tinyinst_.WriteCode(module, padding, padding_bytes);
    offset += padding_bytes;
  }

  info->translated_offset = offset;

  if (info->unwind_codes.size() > 255) {
    WARN("Unwind code array too large");
    return 0;
  }

  BYTE flags = info->version_flags;
  tinyinst_.WriteCode(module, &flags, sizeof(flags));

  BYTE prolog = info->prolog_size;
  tinyinst_.WriteCode(module, &prolog, sizeof(prolog));

  BYTE count = (BYTE)info->unwind_codes.size();
  tinyinst_.WriteCode(module, &count, sizeof(count));

  tinyinst_.WriteCode(module, &info->frame_register, sizeof(info->frame_register));

  // unwind code array
  if (!info->unwind_codes.empty()) {
    tinyinst_.WriteCode(module, &(info->unwind_codes[0]), info->unwind_codes.size() * sizeof(info->unwind_codes[0]));
  }

  // padding
  if (info->unwind_codes.size() % 2) {
    USHORT padding = 0;
    tinyinst_.WriteCode(module, &padding, sizeof(padding));
  }

  if (info->handler) {
    size_t translated_handler = data->translated_handler_map[info->handler];
    DWORD handler_offset = (DWORD)(translated_handler - (size_t)module->instrumented_code_remote);
    tinyinst_.WriteCode(module, &handler_offset, sizeof(handler_offset));

    // in our case, the handler data is going to be a pointer to the original handler data
    tinyinst_.WritePointer(module, info->handler_data);
  }

  return offset;
}

void WinUnwindGenerator::WriteFunctionInfo(ModuleInfo* module, FunctionInfo* info, FunctionTable *functionTable) {
  // write this entry to the function table
  if (functionTable->num_entries >= functionTable->max_entries) {
    FATAL("Insufficient size allocated for function table");
  }
  functionTable->num_entries++;
  DWORD start_offset = (DWORD)(info->function_start - (size_t)module->instrumented_code_remote);
  DWORD end_offset = (DWORD)(info->function_end - (size_t)module->instrumented_code_remote);
  tinyinst_.WriteCodeAtOffset(module, functionTable->offset, &start_offset, sizeof(DWORD));
  functionTable->offset += sizeof(DWORD);
  tinyinst_.WriteCodeAtOffset(module, functionTable->offset, &end_offset, sizeof(DWORD));
  functionTable->offset += sizeof(DWORD);
  tinyinst_.WriteCodeAtOffset(module, functionTable->offset, &info->unwind_info->translated_offset, sizeof(DWORD));
  functionTable->offset += sizeof(DWORD);
}

size_t WinUnwindGenerator::WriteFunctionTable(ModuleInfo* module, FunctionTable& functionTable, size_t max_entries) {
  if (functionTable.addr) return functionTable.addr;

  size_t function_table_addr = tinyinst_.GetCurrentInstrumentedAddress(module);

  // must be DWORD aligned
  if (function_table_addr % sizeof(DWORD)) {
    int padding_bytes = sizeof(DWORD) - (function_table_addr % sizeof(DWORD));
    char padding[] = { 0, 0, 0, 0 };
    tinyinst_.WriteCode(module, padding, padding_bytes);
    function_table_addr += padding_bytes;
  }

  function_table_addr = tinyinst_.GetCurrentInstrumentedAddress(module);
  size_t function_table_offset = module->instrumented_code_allocated;

  if (max_entries < 2) max_entries = 2;
  size_t buf_size = max_entries * sizeof(DWORD) * 3;
  DWORD* buf = (DWORD*)malloc(buf_size);

  DWORD max_offset = (DWORD)module->instrumented_code_size;

  DWORD* cur = buf;
  // Reserve slot 0 as (0, 0, 0xFFFFFFFF) so RtlAddFunctionTable always computes
  // MinimumAddress = BaseAddress + 0 even if the first translated BB is a leaf function.
  *cur = 0; cur++;
  *cur = 0; cur++;
  *cur = 0xFFFFFFFF; cur++;
  for (size_t i = 1; i < max_entries; i++) {
    *cur = max_offset; cur++;
    *cur = max_offset; cur++;
    *cur = 0xFFFFFFFF; cur++;
  }

  tinyinst_.WriteCode(module, buf, buf_size);

  free(buf);

  functionTable.addr = function_table_addr;
  functionTable.num_entries = 1;
  functionTable.max_entries = max_entries;
  functionTable.offset = function_table_offset + 3 * sizeof(DWORD);

  return function_table_addr;
}

size_t WinUnwindGenerator::MaybeRedirectExecution(ModuleInfo* module, size_t IP) {
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  if (!unwind_data || unwind_data->original_function_infos.empty()) {
    return IP;
  }

  size_t code_size_before = module->instrumented_code_allocated;

  // TODO(ifratric) is this sufficient?
  size_t max_function_table_size = unwind_data->original_function_infos.size() * 3;
  size_t max_budget_entries = (module->instrumented_code_size / 4) / (sizeof(DWORD) * 3);
  if (max_budget_entries > 0 && max_function_table_size > max_budget_entries) {
    max_function_table_size = max_budget_entries;
  }
  size_t function_table_addr = WriteFunctionTable(module, unwind_data->function_table, max_function_table_size);

  unwind_data->CommitLastTranslated();

  size_t function_table_old_offset = unwind_data->function_table.offset;
  for (auto iter = unwind_data->translated_infos.begin(); iter != unwind_data->translated_infos.end(); iter++) {
    UnwindInfo* ui = iter->unwind_info;
    if (!ui) {
      ui = ReadUnwindInfoRemote(module, iter->unwind_info_offset);
      iter->unwind_info = ui;
      if (iter->original_entry) {
        iter->original_entry->unwind_info = ui;
      }
    }
    if (!ui) continue;
    if (ui->translated_offset == 0) {
      if (ui->handler) {
        WriteHandler(module, ui->handler);
      }
      WriteUnwindInfo(module, ui);
    }
    WriteFunctionInfo(module, &(*iter), &unwind_data->function_table);
  }
  size_t function_table_new_offset = unwind_data->function_table.offset;
  if (function_table_old_offset != function_table_new_offset) {
    tinyinst_.CommitCode(module, function_table_old_offset, function_table_new_offset - function_table_old_offset);
  }

  unwind_data->translated_infos.clear();

  if (unwind_data->table_registered) {
    // compute how much data we wrote and commit it all to the target process
    size_t code_size_after = module->instrumented_code_allocated;
    if (code_size_after != code_size_before) {
      tinyinst_.CommitCode(module, code_size_before, (code_size_after - code_size_before));
    }

    return IP;
  }

  if (!RtlAddFunctionTable_addr) {
    FATAL("Need to register unwind info but the address of RtlAddFunctionTable is unknown");
  }

  size_t continue_address = tinyinst_.GetCurrentInstrumentedAddress(module);

  tinyinst_.assembler_->OffsetStack(module, -tinyinst_.sp_offset);

  unsigned char register_assembly_part1[] = {
    // push flags and volatile registers
    0x9C, 0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
    // save rbp, rsp
    0x55, // push rbp
    0x48, 0x89, 0xE5, // mov rbp, rsp
    // fix stack alignment
    0x48, 0xF7, 0xC4, 0x0F, 0x00, 0x00, 0x00, // test   rsp,0xf
    0x0F, 0x84, 0x02, 0x00, 0x00, 0x00, // je skip_alignment
    //0x0F, 0x85, 0x02, 0x00, 0x00, 0x00, // jne skip_alignment
    0x6A, 0x00, // push 0
    // load parameters
    0x48, 0x8B, 0x05, 0x1A, 0x00, 0x00, 0x00, // mov rax, [rip+offset]
    0x48, 0x8B, 0x0D, 0x1B, 0x00, 0x00, 0x00, // mov rcx, [rip+offset]
    0x4C, 0x8B, 0x05, 0x1C, 0x00, 0x00, 0x00, // mov r8, [rip+offset]
    0x48, 0x8B, 0x15, 0x1D, 0x00, 0x00, 0x00, // mov rdx, [rip+offset]
    0xE9, 0x20, 0x00, 0x00, 0x00, // jmp 0x18
  };

  tinyinst_.WriteCode(module, register_assembly_part1, sizeof(register_assembly_part1));
  tinyinst_.WritePointer(module, RtlAddFunctionTable_addr);
  tinyinst_.WritePointer(module, function_table_addr);
  tinyinst_.WritePointer(module, (size_t)module->instrumented_code_remote);
  tinyinst_.WritePointer(module, max_function_table_size);

  unsigned char register_assembly_part2[] = {
    // allocate shadow space
    0x48, 0x8D, 0x64, 0x24, 0xE0, // lea rsp,[rsp-0x20]
    // RtlAddFunctionTable(function_table_addr, 1, instrumented_code_remote)
    0xFF, 0xD0, // call rax
    // free shadow space
    0x48, 0x8D, 0x64, 0x24, 0x20, // lea rsp,[rsp+0x20]
    //restore rsp, rbp
    0x48, 0x89, 0xEC, // mov    rsp,rbp
    0x5D, // pop rbp
    // pop volatile registers and flags
    0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58, 0x9D
  };

  tinyinst_.WriteCode(module, register_assembly_part2, sizeof(register_assembly_part2));

  tinyinst_.assembler_->OffsetStack(module, tinyinst_.sp_offset);

  unwind_data->register_breakpoint = tinyinst_.GetCurrentInstrumentedAddress(module);
  tinyinst_.assembler_->Breakpoint(module);
  unwind_data->register_continue_IP = IP;
  tinyinst_.SaveRegisters(&unwind_data->register_saved_registers);

  // compute how much data we wrote and commit it all to the target process
  size_t code_size_after = module->instrumented_code_allocated;
  tinyinst_.CommitCode(module, code_size_before, (code_size_after - code_size_before));

  unwind_data->table_registered = true;

  return continue_address;
}

bool WinUnwindGenerator::HandleBreakpoint(ModuleInfo* module, void* address) {
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  if (!unwind_data) return false;

  if (size_t(address) == unwind_data->register_breakpoint) {
    // size_t rax = tinyinst_.GetRegister(RAX);
    // printf("Registration complete, rax: %zx\n", rax);
    tinyinst_.RestoreRegisters(&unwind_data->register_saved_registers);
    tinyinst_.SetRegister(RIP, unwind_data->register_continue_IP);
    return true;
  }

  auto handler_iter = unwind_data->handler_start_breakpoints.find((size_t)address);
  if (handler_iter != unwind_data->handler_start_breakpoints.end()) {
    // printf("handler start breakpoint\n");

    PDISPATCHER_CONTEXT pdispatcher_context = (PDISPATCHER_CONTEXT)tinyinst_.GetRegister(R9);
    DISPATCHER_CONTEXT dispatcher_context;
 
    tinyinst_.RemoteRead((void*)pdispatcher_context, &dispatcher_context, sizeof(dispatcher_context));

    auto iter = unwind_data->return_addresses.find(dispatcher_context.ControlPc);
    if (iter == unwind_data->return_addresses.end()) {
      WARN("Return address not found");
    } else {
      // lookup original return address from map
      dispatcher_context.ControlPc = iter->second.original_return_address;

      FunctionInfo* original_function_info = iter->second.original_function_info;

      // handler data passed to the instrumented handler is a pointer
      // to the original handler data. Thus we could to read it from memory
      // to restore it.
      // However, it's faster for now to just set it from original_function_info
      // (avoids a RemoteRead)
      // size_t fixed_handler_data;
      // tinyinst_.RemoteRead(dispatcher_context.HandlerData, &fixed_handler_data, sizeof(fixed_handler_data));
      // dispatcher_context.HandlerData = (PVOID)fixed_handler_data;
      if (!original_function_info->unwind_info) {
        original_function_info->unwind_info =
            ReadUnwindInfoRemote(module, original_function_info->unwind_info_offset);
      }
      dispatcher_context.HandlerData = original_function_info->unwind_info
          ? (PVOID)original_function_info->unwind_info->handler_data
          : NULL;

      // seems unecessary for now
      // dispatcher_context.LanguageHandler = (PEXCEPTION_ROUTINE)handler_iter->second;

      // TODO(ifratric) do we need to restore this
      dispatcher_context.ImageBase = module->min_address;
      dispatcher_context.FunctionEntry = (PRUNTIME_FUNCTION)original_function_info->function_info_addr;
    }

    tinyinst_.RemoteWrite((void*)pdispatcher_context, &dispatcher_context, sizeof(dispatcher_context));

    // redirect execution to the corresponding original handler
    tinyinst_.SetRegister(RIP, handler_iter->second);
    return true;
  }

  return false;
}

void WinUnwindGenerator::OnReturnAddress(ModuleInfo* module,
  size_t original_address,
  size_t translated_address)
{
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;

  FunctionInfo *info = unwind_data->LookupFunctionInfoForOther(original_address - 1);
  if (!info) return;

  WinUnwindData::ReturnAddressInfo ret_info;
  ret_info.original_return_address = original_address;
  ret_info.original_function_info = info;

  // printf("Return address %zx %zx\n", translated_address, original_address);

  unwind_data->return_addresses[translated_address] = ret_info;
}

void WinUnwindGenerator::OnBasicBlockStart(ModuleInfo* module,
  size_t original_address,
  size_t translated_address)
{
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  unwind_data->DoTranslate(original_address, translated_address);
}

void WinUnwindGenerator::OnInstruction(ModuleInfo* module,
  size_t original_address,
  size_t translated_address)
{
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  unwind_data->DoTranslate(original_address, translated_address);
}

void WinUnwindGenerator::OnBasicBlockEnd(ModuleInfo* module,
  size_t original_address,
  size_t translated_address)
{
  WinUnwindData* unwind_data = (WinUnwindData*)module->unwind_data;
  if (unwind_data->last_translated_entry) 
    unwind_data->last_translated_entry->function_end = translated_address;
}

#endif // _WIN64
