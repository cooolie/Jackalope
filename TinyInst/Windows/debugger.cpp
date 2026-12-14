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
#include <cctype>
#include <mutex>
#include <vector>

#include "windows.h"
#include "psapi.h"
#include "dbghelp.h"
#include <intrin.h>

#include "../common.h"
#include "debugger.h"

#define BREAKPOINT_UNKNOWN 0
#define BREAKPOINT_ENTRYPOINT 1
#define BREAKPOINT_TARGET 2

#define PERSIST_END_EXCEPTION 0x0F22

// cleans up all breakpoint structures
// does not actually remove breakpoints in target process 
void Debugger::DeleteBreakpoints() {
  for (auto iter = breakpoints.begin(); iter != breakpoints.end(); iter++) {
    delete *iter;
  }
  breakpoints.clear();
}

void Debugger::CreateException(EXCEPTION_RECORD *win_exception_record,
                               Exception *exception)
{
  exception->exception_code = win_exception_record->ExceptionCode;
  exception->module_name.clear();
  exception->module_offset = 0;
  exception->stack_hash = 0;
  exception->has_stack_hash = false;
  exception->registers_summary.clear();
  exception->stack_frames.clear();

  switch (win_exception_record->ExceptionCode) {
  case EXCEPTION_BREAKPOINT:
  case 0x4000001f:
    exception->type = BREAKPOINT;
    break;
  case EXCEPTION_ACCESS_VIOLATION:
    exception->type = ACCESS_VIOLATION;
    break;
  case EXCEPTION_ILLEGAL_INSTRUCTION:
    exception->type = ILLEGAL_INSTRUCTION;
    break;
  case EXCEPTION_STACK_OVERFLOW:
    exception->type = STACK_OVERFLOW;
    break;
  default:
    exception->type = OTHER;
    break;
  }

  exception->ip = win_exception_record->ExceptionAddress;

  exception->maybe_execute_violation = false;
  exception->maybe_write_violation = false;
  exception->access_address = 0;
  if (win_exception_record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
    if (win_exception_record->ExceptionInformation[0] == 8) {
      exception->maybe_execute_violation = true;
    }
    if (win_exception_record->ExceptionInformation[0] == 1) {
      exception->maybe_write_violation = true;
    }

    exception->access_address = (void *)(win_exception_record->ExceptionInformation[1]);
  }
}

namespace {

struct LoadedModuleInfo {
  uint64_t base;
  uint64_t end;
  std::string name;
};

bool ResolveAddressToModule(uint64_t addr,
                            const std::vector<LoadedModuleInfo> &modules,
                            std::string *module_name,
                            size_t *module_offset) {
  for (const auto &mod : modules) {
    if (addr >= mod.base && addr < mod.end) {
      *module_name = mod.name;
      *module_offset = (size_t)(addr - mod.base);
      return true;
    }
  }
  return false;
}

uint32_t Fnv1aUpdate(uint32_t hash, const void *data, size_t len) {
  const unsigned char *bytes = (const unsigned char *)data;
  for (size_t i = 0; i < len; i++) {
    hash ^= bytes[i];
    hash *= 16777619u;
  }
  return hash;
}

}  // namespace

void Debugger::CaptureCrashInfo(Exception *exception) {
  if (!exception || !child_handle) return;

  std::vector<LoadedModuleInfo> loaded_modules;
  std::vector<HMODULE> module_handles(256);
  DWORD needed = 0;
  while (true) {
    DWORD storage_bytes = (DWORD)(module_handles.size() * sizeof(HMODULE));
    if (!EnumProcessModulesEx(child_handle,
                              module_handles.data(),
                              storage_bytes,
                              &needed,
                              LIST_MODULES_ALL)) {
      needed = 0;
      break;
    }
    if (needed <= storage_bytes) break;
    module_handles.resize(needed / sizeof(HMODULE) + 16);
  }

  DWORD num_modules = needed / sizeof(HMODULE);
  loaded_modules.reserve(num_modules);
  for (DWORD i = 0; i < num_modules; i++) {
    MODULEINFO mod_info = {};
    if (!GetModuleInformation(child_handle, module_handles[i], &mod_info, sizeof(mod_info))) {
      continue;
    }
    char base_name[MAX_PATH] = {};
    if (GetModuleBaseNameA(child_handle, module_handles[i], base_name, sizeof(base_name)) == 0) {
      continue;
    }
    LoadedModuleInfo entry;
    entry.base = (uint64_t)(uintptr_t)mod_info.lpBaseOfDll;
    entry.end = entry.base + (uint64_t)mod_info.SizeOfImage;
    entry.name = base_name;
    loaded_modules.push_back(std::move(entry));
  }

  ResolveAddressToModule((uint64_t)(uintptr_t)exception->ip,
                         loaded_modules,
                         &exception->module_name,
                         &exception->module_offset);

  HANDLE thread_handle = GetThreadHandle(thread_id);
  if (!thread_handle) return;

  CONTEXT ctx = {};
  ctx.ContextFlags = CONTEXT_FULL;
  if (!GetThreadContext(thread_handle, &ctx)) return;

  char reg_buf[1024];
#ifdef _WIN64
  snprintf(reg_buf, sizeof(reg_buf),
           "RIP=%016llx RSP=%016llx RBP=%016llx EFLAGS=%08lx\n"
           "RAX=%016llx RBX=%016llx RCX=%016llx RDX=%016llx\n"
           "RSI=%016llx RDI=%016llx R8 =%016llx R9 =%016llx\n"
           "R10=%016llx R11=%016llx R12=%016llx R13=%016llx\n"
           "R14=%016llx R15=%016llx",
           (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp,
           (unsigned long long)ctx.Rbp, (unsigned long)ctx.EFlags,
           (unsigned long long)ctx.Rax, (unsigned long long)ctx.Rbx,
           (unsigned long long)ctx.Rcx, (unsigned long long)ctx.Rdx,
           (unsigned long long)ctx.Rsi, (unsigned long long)ctx.Rdi,
           (unsigned long long)ctx.R8,  (unsigned long long)ctx.R9,
           (unsigned long long)ctx.R10, (unsigned long long)ctx.R11,
           (unsigned long long)ctx.R12, (unsigned long long)ctx.R13,
           (unsigned long long)ctx.R14, (unsigned long long)ctx.R15);
#else
  snprintf(reg_buf, sizeof(reg_buf),
           "EIP=%08lx ESP=%08lx EBP=%08lx EFLAGS=%08lx\n"
           "EAX=%08lx EBX=%08lx ECX=%08lx EDX=%08lx\n"
           "ESI=%08lx EDI=%08lx",
           (unsigned long)ctx.Eip, (unsigned long)ctx.Esp,
           (unsigned long)ctx.Ebp, (unsigned long)ctx.EFlags,
           (unsigned long)ctx.Eax, (unsigned long)ctx.Ebx,
           (unsigned long)ctx.Ecx, (unsigned long)ctx.Edx,
           (unsigned long)ctx.Esi, (unsigned long)ctx.Edi);
#endif
  exception->registers_summary = reg_buf;

  static std::mutex dbghelp_mutex;
  std::lock_guard<std::mutex> lock(dbghelp_mutex);

  SymSetOptions(SYMOPT_DEFERRED_LOADS);
  bool sym_initialized = (SymInitialize(child_handle, NULL, TRUE) != FALSE);

  STACKFRAME64 frame = {};
  DWORD machine_type = 0;
#ifdef _WIN64
  machine_type = IMAGE_FILE_MACHINE_AMD64;
  frame.AddrPC.Offset = ctx.Rip;
  frame.AddrFrame.Offset = ctx.Rbp;
  frame.AddrStack.Offset = ctx.Rsp;
#else
  machine_type = IMAGE_FILE_MACHINE_I386;
  frame.AddrPC.Offset = ctx.Eip;
  frame.AddrFrame.Offset = ctx.Ebp;
  frame.AddrStack.Offset = ctx.Esp;
#endif
  frame.AddrPC.Mode = AddrModeFlat;
  frame.AddrFrame.Mode = AddrModeFlat;
  frame.AddrStack.Mode = AddrModeFlat;

  uint32_t hash = 2166136261u;
  int hashed_frames = 0;
  const int max_hash_frames = 5;
  const int max_trace_frames = 16;

  for (int depth = 0; depth < max_trace_frames; depth++) {
    if (!StackWalk64(machine_type,
                     child_handle,
                     thread_handle,
                     &frame,
                     &ctx,
                     NULL,
                     sym_initialized ? SymFunctionTableAccess64 : NULL,
                     sym_initialized ? SymGetModuleBase64 : NULL,
                     NULL)) {
      break;
    }
    uint64_t pc = frame.AddrPC.Offset;
    if (pc == 0 || pc == PERSIST_END_EXCEPTION) break;

    std::string frame_mod;
    size_t frame_rva = 0;
    char frame_line[512];
    if (ResolveAddressToModule(pc, loaded_modules, &frame_mod, &frame_rva)) {
      snprintf(frame_line, sizeof(frame_line), "#%d %s+0x%zx (0x%llx)",
               depth, frame_mod.c_str(), frame_rva, (unsigned long long)pc);
      exception->stack_frames.push_back(frame_line);
      if (hashed_frames < max_hash_frames) {
        for (char &ch : frame_mod) {
          ch = (char)std::tolower((unsigned char)ch);
        }
        hash = Fnv1aUpdate(hash, frame_mod.data(), frame_mod.size());
        uint64_t rva64 = (uint64_t)frame_rva;
        hash = Fnv1aUpdate(hash, &rva64, sizeof(rva64));
        hashed_frames++;
      }
    } else if (depth == 0) {
      snprintf(frame_line, sizeof(frame_line), "#%d <unknown> (0x%llx)",
               depth, (unsigned long long)pc);
      exception->stack_frames.push_back(frame_line);
      uint16_t page_off = (uint16_t)(pc & 0xfff);
      hash = Fnv1aUpdate(hash, &page_off, sizeof(page_off));
      hashed_frames++;
    } else {
      break;
    }
  }

  if (sym_initialized) {
    SymCleanup(child_handle);
  }

  if (hashed_frames > 0) {
    exception->stack_hash = hash;
    exception->has_stack_hash = true;
  }
}

HANDLE Debugger::GetThreadHandle(DWORD tid) {
  if (tid == cached_tid && cached_thread_handle) {
    return cached_thread_handle;
  }
  auto it = thread_handles.find(tid);
  if (it != thread_handles.end()) {
    cached_tid = tid;
    cached_thread_handle = it->second;
    return it->second;
  }
  HANDLE h = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
  if (!h) {
    FATAL("OpenThread failed for tid %lu (GLE=%lu)", tid, GetLastError());
  }
  thread_handles[tid] = h;
  cached_tid = tid;
  cached_thread_handle = h;
  return h;
}

void Debugger::ClearThreadHandles() {
  for (auto &kv : thread_handles) {
    if (kv.second) CloseHandle(kv.second);
  }
  thread_handles.clear();
  cached_tid = 0;
  cached_thread_handle = NULL;
}

void Debugger::RetrieveThreadContext(bool full) {
  if (have_thread_context && (!full || have_full_context)) return;
  lcContext.ContextFlags = full ? CONTEXT_ALL : (CONTEXT_INTEGER | CONTEXT_CONTROL);
  GetThreadContext(GetThreadHandle(thread_id), &lcContext);
  have_thread_context = true;
  have_full_context = full;
}

void Debugger::SaveRegisters(SavedRegisters* registers) {
  RetrieveThreadContext(true);
  memcpy(&registers->saved_context, &lcContext, sizeof(registers->saved_context));
}

void Debugger::RestoreRegisters(SavedRegisters* registers) {
  have_thread_context = false;
  have_full_context = false;
  memcpy(&lcContext, &registers->saved_context, sizeof(registers->saved_context));

  if (!SetThreadContext(GetThreadHandle(thread_id), &lcContext)) {
    FATAL("Error restoring registers");
  }
}

size_t Debugger::GetRegister(Register r) {
  RetrieveThreadContext();

#ifdef _WIN64

  switch (r) {
  case RAX:
    return lcContext.Rax;
  case RCX:
    return lcContext.Rcx;
  case RDX:
    return lcContext.Rdx;
  case RBX:
    return lcContext.Rbx;
  case RSP:
    return lcContext.Rsp;
  case RBP:
    return lcContext.Rbp;
  case RSI:
    return lcContext.Rsi;
  case RDI:
    return lcContext.Rdi;
  case R8:
    return lcContext.R8;
  case R9:
    return lcContext.R9;
  case R10:
    return lcContext.R10;
  case R11:
    return lcContext.R11;
  case R12:
    return lcContext.R12;
  case R13:
    return lcContext.R13;
  case R14:
    return lcContext.R14;
  case R15:
    return lcContext.R15;
  case RIP:
    return lcContext.Rip;
  default:
    FATAL("Unimplemented");
  }

#else

  switch (r) {
  case RAX:
    return lcContext.Eax;
  case RCX:
    return lcContext.Ecx;
  case RDX:
    return lcContext.Edx;
  case RBX:
    return lcContext.Ebx;
  case RSP:
    return lcContext.Esp;
  case RBP:
    return lcContext.Ebp;
  case RSI:
    return lcContext.Esi;
  case RDI:
    return lcContext.Edi;
  case RIP:
    return lcContext.Eip;
  default:
    FATAL("Unimplemented");
}

#endif

}

void Debugger::SetRegister(Register r, size_t value) {
  RetrieveThreadContext();

#ifdef _WIN64

  switch (r) {
  case RAX:
    lcContext.Rax = value;
    break;
  case RCX:
    lcContext.Rcx = value;
    break;
  case RDX:
    lcContext.Rdx = value;
    break;
  case RBX:
    lcContext.Rbx = value;
    break;
  case RSP:
    lcContext.Rsp = value;
    break;
  case RBP:
    lcContext.Rbp = value;
    break;
  case RSI:
    lcContext.Rsi = value;
    break;
  case RDI:
    lcContext.Rdi = value;
    break;
  case R8:
    lcContext.R8 = value;
    break;
  case R9:
    lcContext.R9 = value;
    break;
  case R10:
    lcContext.R10 = value;
    break;
  case R11:
    lcContext.R11 = value;
    break;
  case R12:
    lcContext.R12 = value;
    break;
  case R13:
    lcContext.R13 = value;
    break;
  case R14:
    lcContext.R14 = value;
    break;
  case R15:
    lcContext.R15 = value;
    break;
  case RIP:
    lcContext.Rip = value;
    break;
  default:
    FATAL("Unimplemented");
  }

#else

  switch (r) {
  case RAX:
    lcContext.Eax = value;
    break;
  case RCX:
    lcContext.Ecx = value;
    break;
  case RDX:
    lcContext.Edx = value;
    break;
  case RBX:
    lcContext.Ebx = value;
    break;
  case RSP:
    lcContext.Esp = value;
    break;
  case RBP:
    lcContext.Ebp = value;
    break;
  case RSI:
    lcContext.Esi = value;
    break;
  case RDI:
    lcContext.Edi = value;
    break;
  case RIP:
    lcContext.Eip = value;
    break;
  default:
    FATAL("Unimplemented");
  }

#endif

  SetThreadContext(GetThreadHandle(thread_id), &lcContext);
}


// converts between MemoryProtection and Windows protection flags
DWORD Debugger::WindowsProtectionFlags(MemoryProtection protection) {
  switch (protection) {
  case READONLY:
    return PAGE_READONLY;
  case READWRITE:
    return PAGE_READWRITE;
  case READEXECUTE:
    return PAGE_EXECUTE_READ;
  case READWRITEEXECUTE:
    return PAGE_EXECUTE_READWRITE;
  default:
    FATAL("Unumplemented memory protection");
  }
}

// allocates memory within 2GB of memory region
// between region_min and region_max
void *Debugger::RemoteAllocateNear(uint64_t region_min,
  uint64_t region_max,
  size_t size,
  MemoryProtection protection,
  bool use_shared_memory)
{
  void *ret = NULL;

  // try before first
  uint64_t min_address = region_max;
  if (min_address < 0x80000000) min_address = 0;
  else min_address -= 0x80000000;
  uint64_t max_address = region_min;
  if (max_address < size) max_address = 0;
  else max_address -= size;

  ret = RemoteAllocateBefore(min_address,
    max_address,
    size,
    protection);

  if (ret) return ret;

  min_address = region_max;
  uint64_t address_range_max = 0xFFFFFFFFFFFFFFFFULL;
  if (child_ptr_size == 4) {
    address_range_max = 0xFFFFFFFFULL;
  }
  if ((address_range_max - 0x80000000) < region_min) {
    max_address = address_range_max - size;
  } else {
    max_address = region_min + 0x80000000 - size;
  }

  ret = RemoteAllocateAfter(min_address,
    max_address,
    size,
    protection);

  return ret;
}

// allocates memory in target process
void* Debugger::RemoteAllocate(size_t size, MemoryProtection protection) {
  DWORD protection_flags = WindowsProtectionFlags(protection);

  void* ret_address = VirtualAllocEx(child_handle,
    0,
    size,
    MEM_COMMIT | MEM_RESERVE,
    protection_flags);

  return ret_address;
}

// allocates memory in target process as close as possible
// to max_address, but at address larger than min_address
void *Debugger::RemoteAllocateBefore(uint64_t min_address,
  uint64_t max_address,
  size_t size,
  MemoryProtection protection)
{
  DWORD protection_flags = WindowsProtectionFlags(protection);

  MEMORY_BASIC_INFORMATION meminfobuf;
  void *ret_address = NULL;

  uint64_t cur_code = max_address;
  while (cur_code > min_address) {
    // Don't attempt allocating on the null page
    if (cur_code < 0x1000) break;

    size_t step = size;

    size_t query_ret = VirtualQueryEx(child_handle,
      (LPCVOID)cur_code,
      &meminfobuf,
      sizeof(MEMORY_BASIC_INFORMATION));
    if (!query_ret) break;

    if (meminfobuf.State == MEM_FREE) {
      if (meminfobuf.RegionSize >= size) {
        size_t address = (size_t)meminfobuf.BaseAddress +
          (meminfobuf.RegionSize - size);
        ret_address = VirtualAllocEx(child_handle,
          (LPVOID)address,
          size,
          MEM_COMMIT | MEM_RESERVE,
          protection_flags);
        if (ret_address) {
          if (((size_t)ret_address >= min_address) &&
            ((size_t)ret_address <= max_address)) {
            return ret_address;
          } else {
            return NULL;
          }
        }
      } else {
        step = size - meminfobuf.RegionSize;
      }
    }

    cur_code = (size_t)meminfobuf.BaseAddress;
    if (cur_code < step) break;
    else cur_code -= step;
  }

  return ret_address;
}

// allocates memory in target process as close as possible
// to min_address, but not higher than max_address
void *Debugger::RemoteAllocateAfter(uint64_t min_address,
  uint64_t max_address,
  size_t size,
  MemoryProtection protection)
{
  DWORD protection_flags = WindowsProtectionFlags(protection);

  MEMORY_BASIC_INFORMATION meminfobuf;
  void *ret_address = NULL;

  uint64_t cur_code = min_address;
  while (cur_code < max_address) {
    size_t query_ret = VirtualQueryEx(child_handle,
      (LPCVOID)cur_code,
      &meminfobuf,
      sizeof(MEMORY_BASIC_INFORMATION));
    if (!query_ret) break;

    if (meminfobuf.State == MEM_FREE) {
      size_t region_address = (size_t)meminfobuf.BaseAddress;
      size_t region_size = meminfobuf.RegionSize;
      // make sure we are allocating on an address that
      // is aligned according to allocation_granularity
      size_t alignment = region_address & (allocation_granularity - 1);
      if (alignment) {
        size_t offset = (allocation_granularity - alignment);
        region_address += offset;
        if (region_size > offset) {
          region_size -= offset;
        } else {
          region_size = 0;
        }
      }
      if (region_size >= size) {
        ret_address = VirtualAllocEx(child_handle,
          (LPVOID)region_address,
          size,
          MEM_COMMIT | MEM_RESERVE,
          protection_flags);
        if (ret_address) {
          if (((size_t)ret_address >= min_address) &&
            ((size_t)ret_address <= max_address)) {
            return ret_address;
          } else {
            return NULL;
          }
        }
      }
    }

    cur_code = (size_t)meminfobuf.BaseAddress + meminfobuf.RegionSize;
  }

  return ret_address;
}

void Debugger::RemoteFree(void *address, size_t size) {
  if (!child_handle) return;
  VirtualFreeEx(child_handle, address, 0, MEM_RELEASE);
}

void *Debugger::RemoteAllocateSharedNear(uint64_t region_min,
                                         uint64_t region_max,
                                         size_t size,
                                         MemoryProtection protection,
                                         void **local_out,
                                         void **handle_out) {
  *local_out = NULL;
  *handle_out = NULL;
  if (!child_handle || size == 0) return NULL;

  typedef LONG (NTAPI *PFN_NtMapViewOfSection)(
      HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
      PSIZE_T, DWORD, ULONG, ULONG);
  typedef LONG (NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, PVOID);
  static PFN_NtMapViewOfSection pNtMapViewOfSection =
      (PFN_NtMapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
  static PFN_NtUnmapViewOfSection pNtUnmapViewOfSection =
      (PFN_NtUnmapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
  if (!pNtMapViewOfSection || !pNtUnmapViewOfSection) return NULL;

  size_t alloc_size = (size + 0xFFF) & ~(size_t)0xFFF;
  bool is_exec = (protection == READEXECUTE || protection == READWRITEEXECUTE);
  DWORD sec_prot = is_exec ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
  HANDLE hMap = CreateFileMappingA(
      INVALID_HANDLE_VALUE, NULL, sec_prot,
      (DWORD)((uint64_t)alloc_size >> 32), (DWORD)(alloc_size & 0xFFFFFFFFULL), NULL);
  if (!hMap) return NULL;

  void *local_view = MapViewOfFile(hMap, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, alloc_size);
  if (!local_view) {
    CloseHandle(hMap);
    return NULL;
  }
  memset(local_view, 0, alloc_size);

  DWORD prot = WindowsProtectionFlags(protection);
  DWORD map_prot = is_exec ? prot : PAGE_READWRITE;
  auto try_map_range = [&](uint64_t min_addr, uint64_t max_addr, bool forward) -> void * {
    MEMORY_BASIC_INFORMATION mbi;
    if (forward) {
      uint64_t cur = min_addr;
      while (cur < max_addr) {
        if (!VirtualQueryEx(child_handle, (LPCVOID)cur, &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_FREE) {
          size_t addr = (size_t)mbi.BaseAddress;
          size_t rsize = mbi.RegionSize;
          size_t align = addr & (allocation_granularity - 1);
          if (align) {
            size_t off = allocation_granularity - align;
            addr += off;
            rsize = (rsize > off) ? (rsize - off) : 0;
          }
          if (rsize >= alloc_size && addr >= min_addr && addr <= max_addr) {
            PVOID base = (PVOID)addr;
            SIZE_T vsize = alloc_size;
            if (pNtMapViewOfSection(hMap, child_handle, &base, 0, 0, NULL, &vsize, 2, 0, map_prot) >= 0 && base) {
              if ((uint64_t)base >= min_addr && (uint64_t)base <= max_addr) {
                DWORD old_prot;
                if (map_prot == prot || VirtualProtectEx(child_handle, base, alloc_size, prot, &old_prot)) {
                  return base;
                }
              }
              pNtUnmapViewOfSection(child_handle, base);
            }
          }
        }
        uint64_t next = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= cur) break;
        cur = next;
      }
    } else {
      uint64_t cur = max_addr;
      while (cur > min_addr && cur >= 0x1000) {
        size_t step = alloc_size;
        if (!VirtualQueryEx(child_handle, (LPCVOID)cur, &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_FREE) {
          if (mbi.RegionSize >= alloc_size) {
            size_t addr = ((size_t)mbi.BaseAddress + mbi.RegionSize - alloc_size) & ~(allocation_granularity - 1);
            if (addr >= (size_t)mbi.BaseAddress && addr >= min_addr && addr <= max_addr) {
              PVOID base = (PVOID)addr;
              SIZE_T vsize = alloc_size;
              if (pNtMapViewOfSection(hMap, child_handle, &base, 0, 0, NULL, &vsize, 2, 0, map_prot) >= 0 && base) {
                if ((uint64_t)base >= min_addr && (uint64_t)base <= max_addr) {
                  DWORD old_prot;
                  if (map_prot == prot || VirtualProtectEx(child_handle, base, alloc_size, prot, &old_prot)) {
                    return base;
                  }
                }
                pNtUnmapViewOfSection(child_handle, base);
              }
            }
          } else {
            step = alloc_size - mbi.RegionSize;
          }
        }
        uint64_t base_cur = (uint64_t)mbi.BaseAddress;
        if (base_cur <= step) break;
        cur = base_cur - step;
      }
    }
    return NULL;
  };

  uint64_t min_before = (region_max < 0x80000000ULL) ? 0 : (region_max - 0x80000000ULL);
  uint64_t max_before = (region_min < alloc_size) ? 0 : (region_min - alloc_size);
  void *remote_addr = try_map_range(min_before, max_before, false);

  if (!remote_addr) {
    uint64_t addr_max = (child_ptr_size == 4) ? 0xFFFFFFFFULL : 0xFFFFFFFFFFFFFFFFULL;
    uint64_t max_after = ((addr_max - 0x80000000ULL) < region_min)
        ? (addr_max - alloc_size)
        : (region_min + 0x80000000ULL - alloc_size);
    remote_addr = try_map_range(region_max, max_after, true);
  }

  if (!remote_addr) {
    UnmapViewOfFile(local_view);
    CloseHandle(hMap);
    return NULL;
  }

  *local_out = local_view;
  *handle_out = (void *)hMap;
  return remote_addr;
}

void Debugger::RemoteFreeShared(void *local_view, void *handle, void *remote_addr, size_t size) {
  if (remote_addr && child_handle) {
    typedef LONG (NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, PVOID);
    static PFN_NtUnmapViewOfSection pNtUnmapViewOfSection =
        (PFN_NtUnmapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
    if (pNtUnmapViewOfSection) {
      pNtUnmapViewOfSection(child_handle, remote_addr);
    }
  }
  if (local_view) {
    UnmapViewOfFile(local_view);
  }
  if (handle) {
    CloseHandle((HANDLE)handle);
  }
}

void Debugger::RemoteWrite(void *address, const void *buffer, size_t size) {
  SIZE_T size_written;
  if (WriteProcessMemory(
    child_handle,
    address,
    buffer,
    size,
    &size_written))
  {
    return;
  }

  // we need to (a) read page permissions
  // (b) make it writable, and (c) restore permissions
  DWORD oldProtect;
  if (!VirtualProtectEx(child_handle,
    address,
    size,
    PAGE_READWRITE,
    &oldProtect))
  {
    FATAL("Error in VirtualProtectEx");
  }

  if (!WriteProcessMemory(
    child_handle,
    address,
    buffer,
    size,
    &size_written))
  {
    FATAL("Error writing target memory\n");
  }

  DWORD ignore;
  if (!VirtualProtectEx(child_handle,
    address,
    size,
    oldProtect,
    &ignore))
  {
    FATAL("Error in VirtualProtectEx");
  }
}

void Debugger::RemoteRead(void *address, void *buffer, size_t size) {
  SIZE_T size_read;
  if (!ReadProcessMemory(
    child_handle,
    address,
    buffer,
    size,
    &size_read))
  {
    FATAL("Error reading target memory\n");
  }
}

bool Debugger::TryRemoteRead(void *address, void *buffer, size_t size) {
  SIZE_T size_read = 0;
  return ReadProcessMemory(child_handle, address, buffer, size, &size_read) &&
         size_read == size;
}

void Debugger::RemoteProtect(void *address, size_t size, MemoryProtection protect) {
  DWORD protection_flags = WindowsProtectionFlags(protect);
  DWORD old_protect;

  if (!VirtualProtectEx(child_handle,
    address,
    size,
    protection_flags,
    &old_protect))
  {
    FATAL("Could not apply memory protection");
  }
}


// detects executable memory regions in the module
// makes them non-executable
// and copies code out into this process
void Debugger::ExtractCodeRanges(void *module_base,
                                 size_t min_address,
                                 size_t max_address,
                                 std::list<AddressRange> *executable_ranges,
                                 size_t *code_size,
                                 bool do_protect)
{
  LPCVOID end_address = (void *)max_address;
  LPCVOID cur_address = (void *)min_address;
  MEMORY_BASIC_INFORMATION meminfobuf;

  AddressRange newRange;

  for (auto iter = executable_ranges->begin();
    iter != executable_ranges->end(); iter++)
  {
    free(iter->data);
  }
  executable_ranges->clear();
  *code_size = 0;

  while (cur_address < end_address) {
    size_t ret = VirtualQueryEx(child_handle,
      cur_address,
      &meminfobuf,
      sizeof(MEMORY_BASIC_INFORMATION));
    if (!ret) break;

    if (meminfobuf.Protect & 0xF0) {
      // printf("%p, %llx, %lx\n", meminfobuf.BaseAddress, meminfobuf.RegionSize, meminfobuf.Protect);

      SIZE_T size_read;
      newRange.data = (char *)malloc(meminfobuf.RegionSize);
      if (!ReadProcessMemory(child_handle,
        meminfobuf.BaseAddress,
        newRange.data,
        meminfobuf.RegionSize,
        &size_read))
      {
        FATAL("Error in ReadProcessMemory");
      }
      if (size_read != meminfobuf.RegionSize) {
        FATAL("Error in ReadProcessMemory");
      }

      if(do_protect) {
        uint8_t low = meminfobuf.Protect & 0xFF;
        low = low >> 4;
        DWORD newProtect = (meminfobuf.Protect & 0xFFFFFF00) + low;
        DWORD oldProtect;
        if (!VirtualProtectEx(child_handle,
                              meminfobuf.BaseAddress,
                              meminfobuf.RegionSize,
                              newProtect,
                              &oldProtect))
        {
          FATAL("Error in VirtualProtectEx");
        }
      }

      newRange.from = (size_t)meminfobuf.BaseAddress;
      newRange.to = (size_t)meminfobuf.BaseAddress + meminfobuf.RegionSize;
      executable_ranges->push_back(newRange);

      *code_size += newRange.to - newRange.from;
    }

    cur_address = (char *)meminfobuf.BaseAddress + meminfobuf.RegionSize;
  }
}

// sets all pages containing (previously detected)
// code to non-executable
void Debugger::ProtectCodeRanges(std::list<AddressRange> *executable_ranges) {
  MEMORY_BASIC_INFORMATION meminfobuf;

  for (auto iter = executable_ranges->begin();
    iter != executable_ranges->end(); iter++)
  {
    size_t ret = VirtualQueryEx(child_handle,
      (void *)iter->from,
      &meminfobuf,
      sizeof(MEMORY_BASIC_INFORMATION));

    // if the module was already instrumented, everything must be the same as before
    if (!ret) {
      FATAL("Error in ProtectCodeRanges."
        "Target incompatible with persist_instrumentation_data");
    }
    if (iter->from != (size_t)meminfobuf.BaseAddress) {
      FATAL("Error in ProtectCodeRanges."
        "Target incompatible with persist_instrumentation_data");
    }
    if (iter->to != (size_t)meminfobuf.BaseAddress + meminfobuf.RegionSize) {
      FATAL("Error in ProtectCodeRanges."
        "Target incompatible with persist_instrumentation_data");
    }
    if (!(meminfobuf.Protect & 0xF0)) {
      FATAL("Error in ProtectCodeRanges."
        "Target incompatible with persist_instrumentation_data");
    }

    uint8_t low = meminfobuf.Protect & 0xFF;
    low = low >> 4;
    DWORD newProtect = (meminfobuf.Protect & 0xFFFFFF00) + low;
    DWORD oldProtect;
    if (!VirtualProtectEx(child_handle,
      meminfobuf.BaseAddress,
      meminfobuf.RegionSize,
      newProtect,
      &oldProtect))
    {
      FATAL("Error in VirtualProtectEx");
    }
  }
}

void Debugger::PatchPointersRemote(size_t min_address, size_t max_address, std::unordered_map<size_t, size_t>& search_replace) {
  if (child_ptr_size == 4) {
    PatchPointersRemoteT<uint32_t>(min_address, max_address, search_replace);
  } else {
    PatchPointersRemoteT<uint64_t>(min_address, max_address, search_replace);
  }
}

template<typename T>
void Debugger::PatchPointersRemoteT(size_t min_address, size_t max_address, std::unordered_map<size_t, size_t>& search_replace) {
  size_t module_size = max_address - min_address;
  char* buf = (char *)malloc(module_size);
  RemoteRead((void *)min_address, buf, module_size);

  size_t remote_address = min_address;
  for (size_t i = 0; i < (module_size - child_ptr_size + 1); i++) {
    T ptr = *(T *)(buf + i);
    auto iter = search_replace.find(ptr);
    if (iter != search_replace.end()) {
      // printf("patching entry %zx at address %zx\n", (size_t)ptr, remote_address);
      T fixed_ptr = (T)iter->second;
      RemoteWrite((void *)remote_address, &fixed_ptr, child_ptr_size);
    }
    remote_address += 1;
  }

  free(buf);
}

bool Debugger::IndexModuleDataPointers(
    size_t min_address, size_t max_address,
    const std::list<AddressRange>& executable_ranges,
    std::unordered_map<uint32_t, std::vector<uint32_t>>* target_to_slots) {
  target_to_slots->clear();
  if (!child_handle || min_address >= max_address || executable_ranges.empty()) {
    return false;
  }
  if (child_ptr_size != 8 && child_ptr_size != 4) return false;

  std::unordered_set<size_t> exception_handlers;
  GetExceptionHandlers(min_address, exception_handlers);

  size_t exec_min = (size_t)-1;
  size_t exec_max = 0;
  for (const auto& r : executable_ranges) {
    if (r.from < exec_min) exec_min = r.from;
    if (r.to > exec_max) exec_max = r.to;
  }

  std::vector<unsigned char> buf;
  size_t cur = min_address;
  while (cur < max_address) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQueryEx(child_handle, (LPCVOID)cur, &mbi, sizeof(mbi))) {
      break;
    }
    size_t region_start = (size_t)mbi.BaseAddress;
    size_t region_end = region_start + mbi.RegionSize;
    if (region_end <= cur) break;
    if (region_start < min_address) region_start = min_address;
    if (region_end > max_address) region_end = max_address;

    DWORD prot = mbi.Protect & 0xFF;
    bool is_readable_data =
        (mbi.State == MEM_COMMIT) &&
        ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) &&
        (prot == PAGE_READONLY || prot == PAGE_READWRITE ||
         prot == PAGE_WRITECOPY);

    if (is_readable_data && region_end > region_start) {
      size_t sz = region_end - region_start;
      buf.resize(sz);
      SIZE_T num_read = 0;
      if (ReadProcessMemory(child_handle, (LPCVOID)region_start, buf.data(), sz, &num_read) &&
          num_read >= child_ptr_size) {
        size_t align_pad = (child_ptr_size - (region_start % child_ptr_size)) % child_ptr_size;
        for (size_t off = align_pad; off + child_ptr_size <= num_read; off += child_ptr_size) {
          size_t ptr = (child_ptr_size == 8)
                           ? (size_t)(*(const uint64_t *)(buf.data() + off))
                           : (size_t)(*(const uint32_t *)(buf.data() + off));
          if (ptr < exec_min || ptr >= exec_max) continue;
          if (exception_handlers.find(ptr) != exception_handlers.end()) continue;
          bool in_exec = false;
          for (const auto& r : executable_ranges) {
            if (ptr >= r.from && ptr < r.to) {
              in_exec = true;
              break;
            }
          }
          if (!in_exec) continue;
          uint32_t target_rva = (uint32_t)(ptr - min_address);
          uint32_t slot_rva = (uint32_t)((region_start + off) - min_address);
          (*target_to_slots)[target_rva].push_back(slot_rva);
        }
      }
    }
    cur = region_end;
  }
  return true;
}

bool Debugger::IndexSingleExternalModuleIAT(
    void *ext_mod_base,
    size_t min_address, size_t max_address,
    const std::list<AddressRange>& executable_ranges,
    std::unordered_map<uint32_t, std::vector<size_t>>* target_to_ext_slots,
    std::vector<std::pair<size_t, size_t>>* ext_delay_ranges) {
  size_t mod_base = (size_t)ext_mod_base;
  if (!child_handle || mod_base == 0 || mod_base == min_address ||
      min_address >= max_address || executable_ranges.empty()) {
    return false;
  }
  if (child_ptr_size != 8 && child_ptr_size != 4) return false;

  size_t exec_min = (size_t)-1;
  size_t exec_max = 0;
  for (const auto& r : executable_ranges) {
    if (r.from < exec_min) exec_min = r.from;
    if (r.to > exec_max) exec_max = r.to;
  }

  auto scan_buf = [&](size_t base_va, const unsigned char *buf, size_t sz) {
    for (size_t off = 0; off + child_ptr_size <= sz; off += child_ptr_size) {
      size_t ptr = (child_ptr_size == 8)
                       ? (size_t)(*(const uint64_t *)(buf + off))
                       : (size_t)(*(const uint32_t *)(buf + off));
      if (ptr < exec_min || ptr >= exec_max) continue;
      bool in_exec = false;
      for (const auto& r : executable_ranges) {
        if (ptr >= r.from && ptr < r.to) {
          in_exec = true;
          break;
        }
      }
      if (!in_exec) continue;
      uint32_t target_rva = (uint32_t)(ptr - min_address);
      (*target_to_ext_slots)[target_rva].push_back(base_va + off);
    }
  };

  std::vector<unsigned char> iat_data;
  size_t iat_min = 0, iat_max = 0;
  if (GetReadOnlyIAT((void *)mod_base, &iat_min, &iat_max, &iat_data)) {
    scan_buf(iat_min, iat_data.data(), iat_data.size());
  }

  unsigned char headers[4096];
  SIZE_T hdr_read = 0;
  if (!ReadProcessMemory(child_handle, (LPCVOID)mod_base, headers, sizeof(headers), &hdr_read) ||
      hdr_read < 0x100) {
    return true;
  }
  DWORD pe_offset = *((DWORD *)(headers + 0x3C));
  if (pe_offset + 0x18 > hdr_read) return true;
  unsigned char *pe = headers + pe_offset;
  if (*((DWORD *)pe) != 0x00004550) return true;
  WORD num_sections = *((WORD *)(pe + 6));
  WORD opt_hdr_size = *((WORD *)(pe + 20));
  WORD characteristics = *((WORD *)(pe + 22));
  bool is_main_exe = (characteristics & IMAGE_FILE_DLL) == 0;
  size_t sec_table_off = pe_offset + 0x18 + opt_hdr_size;
  if (sec_table_off + (size_t)num_sections * 40 > hdr_read) return true;
  for (WORD s = 0; s < num_sections; s++) {
    unsigned char *sec = headers + sec_table_off + (size_t)s * 40;
    bool is_didat = (memcmp(sec, ".didat", 6) == 0 && (sec[6] == '\0' || sec[6] == 'a'));
    DWORD sec_chars = *((DWORD *)(sec + 36));
    bool is_exe_writable_data =
        is_main_exe &&
        ((sec_chars & IMAGE_SCN_MEM_WRITE) != 0) &&
        ((sec_chars & IMAGE_SCN_MEM_EXECUTE) == 0);
    if (is_didat || is_exe_writable_data) {
      DWORD virt_size = *((DWORD *)(sec + 8));
      DWORD virt_addr = *((DWORD *)(sec + 12));
      DWORD max_scan = is_didat ? (256 * 1024) : (4 * 1024 * 1024);
      if (virt_addr != 0 && virt_size >= (DWORD)child_ptr_size && virt_size <= max_scan) {
        size_t sec_va = mod_base + virt_addr;
        if (ext_delay_ranges && (is_didat || virt_size <= 256 * 1024)) {
          ext_delay_ranges->push_back({sec_va, (size_t)virt_size});
        }
        iat_data.resize(virt_size);
        SIZE_T sec_read = 0;
        if (ReadProcessMemory(child_handle, (LPCVOID)sec_va, iat_data.data(), virt_size, &sec_read) &&
            sec_read >= child_ptr_size) {
          scan_buf(sec_va, iat_data.data(), sec_read);
        }
      }
    }
  }
  return true;
}

size_t Debugger::FindWarbirdNtQuerySystemInformationIAT(void *base_address) {
  if (!child_handle || !base_address || child_ptr_size != 8) return 0;

  unsigned char headers[4096];
  SIZE_T hdr_read = 0;
  if (!ReadProcessMemory(child_handle, base_address, headers, sizeof(headers), &hdr_read) ||
      hdr_read < 0x100) {
    return 0;
  }
  DWORD pe_offset = *((DWORD *)(headers + 0x3C));
  if (pe_offset + 0x18 > hdr_read) return 0;
  unsigned char *pe = headers + pe_offset;
  if (*((DWORD *)pe) != 0x00004550) return 0;
  WORD num_sections = *((WORD *)(pe + 6));
  WORD opt_hdr_size = *((WORD *)(pe + 20));
  if (pe_offset + 0x18 + opt_hdr_size > hdr_read) return 0;
  WORD opt_magic = *((WORD *)(pe + 0x18));
  if (opt_magic != 0x20B) return 0;

  size_t sec_table_off = pe_offset + 0x18 + opt_hdr_size;
  if (sec_table_off + (size_t)num_sections * 40 > hdr_read) return 0;
  bool has_warbird_section = false;
  for (WORD section_idx = 0; section_idx < num_sections; section_idx++) {
    unsigned char *sec = headers + sec_table_off + (size_t)section_idx * 40;
    if (memcmp(sec, "?g_Encry", 8) == 0) {
      has_warbird_section = true;
      break;
    }
  }
  if (!has_warbird_section) return 0;

  // PE32+ DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] (index 1) is at opt_hdr + 0x78.
  if (opt_hdr_size < 0x80) return 0;
  DWORD import_rva = *((DWORD *)(pe + 0x18 + 0x78));
  DWORD import_size = *((DWORD *)(pe + 0x18 + 0x7C));
  if (import_rva == 0 || import_size < 20 || import_size > 1024 * 1024) return 0;

  std::vector<unsigned char> import_dir(import_size);
  SIZE_T imp_read = 0;
  size_t mod_base = (size_t)base_address;
  if (!ReadProcessMemory(child_handle, (LPCVOID)(mod_base + import_rva),
                         import_dir.data(), import_size, &imp_read) ||
      imp_read < 20) {
    return 0;
  }

  for (size_t desc_off = 0; desc_off + 20 <= imp_read; desc_off += 20) {
    DWORD orig_first_thunk = *((DWORD *)(import_dir.data() + desc_off + 0));
    DWORD name_rva = *((DWORD *)(import_dir.data() + desc_off + 12));
    DWORD first_thunk = *((DWORD *)(import_dir.data() + desc_off + 16));
    if (orig_first_thunk == 0 && first_thunk == 0) break;
    if (name_rva == 0 || first_thunk == 0) continue;

    char dll_name[64] = {};
    SIZE_T name_read = 0;
    if (!ReadProcessMemory(child_handle, (LPCVOID)(mod_base + name_rva),
                           dll_name, sizeof(dll_name) - 1, &name_read) ||
        name_read == 0) {
      continue;
    }
    dll_name[sizeof(dll_name) - 1] = '\0';
    if (_stricmp(dll_name, "ntdll.dll") != 0) continue;

    DWORD ilt_rva = orig_first_thunk ? orig_first_thunk : first_thunk;
    for (size_t thunk_idx = 0; thunk_idx < 4096; thunk_idx++) {
      uint64_t thunk_val = 0;
      SIZE_T thunk_read = 0;
      if (!ReadProcessMemory(child_handle, (LPCVOID)(mod_base + ilt_rva + thunk_idx * 8),
                             &thunk_val, sizeof(thunk_val), &thunk_read) ||
          thunk_read != sizeof(thunk_val)) {
        break;
      }
      if (thunk_val == 0) break;
      if (thunk_val & (1ULL << 63)) continue;

      DWORD hint_name_rva = (DWORD)(thunk_val & 0x7FFFFFFFULL);
      char func_name[64] = {};
      SIZE_T func_read = 0;
      if (!ReadProcessMemory(child_handle, (LPCVOID)(mod_base + hint_name_rva + 2),
                             func_name, sizeof(func_name) - 1, &func_read) ||
          func_read == 0) {
        continue;
      }
      func_name[sizeof(func_name) - 1] = '\0';
      if (strcmp(func_name, "NtQuerySystemInformation") == 0) {
        return mod_base + first_thunk + thunk_idx * 8;
      }
    }
  }

  return 0;
}

bool Debugger::IndexExternalModuleIATs(
    size_t min_address, size_t max_address,
    const std::list<AddressRange>& executable_ranges,
    std::unordered_map<uint32_t, std::vector<size_t>>* target_to_ext_slots,
    std::vector<std::pair<size_t, size_t>>* ext_delay_ranges) {
  target_to_ext_slots->clear();
  if (ext_delay_ranges) ext_delay_ranges->clear();
  if (!child_handle || min_address >= max_address || executable_ranges.empty()) {
    return false;
  }
  if (child_ptr_size != 8 && child_ptr_size != 4) return false;

  HMODULE *modules = NULL;
  DWORD num_modules = GetLoadedModules(&modules);
  if (!modules || num_modules == 0) return false;

  for (DWORD m = 0; m < num_modules; m++) {
    IndexSingleExternalModuleIAT((void *)modules[m], min_address, max_address,
                                 executable_ranges, target_to_ext_slots, ext_delay_ranges);
  }
  free(modules);
  return true;
}

// returns an array of handles for all modules loaded in the target process
DWORD Debugger::GetLoadedModules(HMODULE **modules) {
  DWORD module_handle_storage_size = 1024 * sizeof(HMODULE);
  HMODULE *module_handles = (HMODULE *)malloc(module_handle_storage_size);
  DWORD hmodules_size;
  while (true) {
    if (!EnumProcessModulesEx(child_handle,
                              module_handles,
                              module_handle_storage_size,
                              &hmodules_size,
                              LIST_MODULES_ALL))
    {
      FATAL("EnumProcessModules failed, %x\n", GetLastError());
    }
    if (hmodules_size <= module_handle_storage_size) break;
    module_handle_storage_size *= 2;
    module_handles = (HMODULE *)realloc(module_handles, module_handle_storage_size);
  }
  *modules = module_handles;
  return hmodules_size / sizeof(HMODULE);
}

// parses PE headers and gets the module entypoint
void *Debugger::GetModuleEntrypoint(void *base_address) {
  unsigned char headers[4096];
  SIZE_T num_read = 0;
  if (!ReadProcessMemory(child_handle, base_address, headers, 4096, &num_read) ||
     (num_read != 4096))
  {
    FATAL("Error reading target memory\n");
  }
  DWORD pe_offset;
  pe_offset = *((DWORD *)(headers + 0x3C));
  unsigned char *pe = headers + pe_offset;
  DWORD signature = *((DWORD *)pe);
  if (signature != 0x00004550) {
    FATAL("PE signature error\n");
  }
  pe = pe + 0x18;
  WORD magic = *((WORD *)pe);
  if ((magic != 0x10b) && (magic != 0x20b)) {
    FATAL("Unknown PE magic value\n");
  }
  DWORD entrypoint_offset = *((DWORD *)(pe + 16));
  if (entrypoint_offset == 0) return NULL;
  return (char *)base_address + entrypoint_offset;
}

// parses PE headers and gets the image size
DWORD Debugger::GetImageSize(void *base_address) {
  unsigned char headers[4096];
  SIZE_T num_read = 0;
  if (!ReadProcessMemory(child_handle, base_address, headers, 4096, &num_read) ||
    (num_read != 4096))
  {
    FATAL("Error reading target memory\n");
  }
  DWORD pe_offset;
  pe_offset = *((DWORD *)(headers + 0x3C));
  unsigned char *pe = headers + pe_offset;
  DWORD signature = *((DWORD *)pe);
  if (signature != 0x00004550) {
    FATAL("PE signature error\n");
  }
  pe = pe + 0x18;
  WORD magic = *((WORD *)pe);
  if ((magic != 0x10b) && (magic != 0x20b)) {
    FATAL("Unknown PE magic value\n");
  }
  DWORD SizeOfImage = *((DWORD *)(pe + 56));
  return SizeOfImage;
}


// parses PE headers and gets the image size
void Debugger::GetImageSize(void *base_address, size_t *min_address, size_t *max_address) {
  *min_address = (size_t)base_address;
  DWORD SizeOfImage = GetImageSize(base_address);
  *max_address = *min_address + SizeOfImage;
}

bool Debugger::GetReadOnlyIAT(void *base_address, size_t *iat_min, size_t *iat_max, std::vector<unsigned char> *iat_data) {
  *iat_min = 0;
  *iat_max = 0;
  iat_data->clear();
  if (!base_address || !child_handle) return false;

  unsigned char headers[4096];
  SIZE_T num_read = 0;
  if (!ReadProcessMemory(child_handle, base_address, headers, sizeof(headers), &num_read) ||
      num_read < 0x100) {
    return false;
  }
  DWORD pe_offset = *((DWORD *)(headers + 0x3C));
  if (pe_offset + 0x108 > num_read) return false;
  unsigned char *pe = headers + pe_offset;
  if (*((DWORD *)pe) != 0x00004550) return false;
  pe += 0x18;
  WORD magic = *((WORD *)pe);
  DWORD num_rvas = 0;
  DWORD iat_rva = 0;
  DWORD iat_size = 0;
  if (magic == 0x20b) {
    if (pe_offset + 0x18 + 216 > num_read) return false;
    num_rvas = *((DWORD *)(pe + 108));
    if (num_rvas <= 12) return false;
    iat_rva = *((DWORD *)(pe + 208));
    iat_size = *((DWORD *)(pe + 212));
  } else if (magic == 0x10b) {
    if (pe_offset + 0x18 + 200 > num_read) return false;
    num_rvas = *((DWORD *)(pe + 92));
    if (num_rvas <= 12) return false;
    iat_rva = *((DWORD *)(pe + 192));
    iat_size = *((DWORD *)(pe + 196));
  } else {
    return false;
  }
  if (iat_rva == 0 || iat_size == 0 || iat_size > 1024 * 1024) return false;

  size_t start_addr = (size_t)base_address + iat_rva;
  MEMORY_BASIC_INFORMATION mbi;
  if (!VirtualQueryEx(child_handle, (LPCVOID)start_addr, &mbi, sizeof(mbi))) return false;
  if (mbi.Protect != PAGE_READONLY && mbi.Protect != PAGE_EXECUTE_READ) return false;
  if ((size_t)mbi.BaseAddress + mbi.RegionSize < start_addr + iat_size) return false;

  iat_data->resize(iat_size);
  SIZE_T iat_read = 0;
  if (!ReadProcessMemory(child_handle, (LPCVOID)start_addr, iat_data->data(), iat_size, &iat_read) ||
      iat_read != iat_size) {
    iat_data->clear();
    return false;
  }
  *iat_min = start_addr;
  *iat_max = start_addr + iat_size;
  return true;
}

// adds a one-time breakpoint at a specified address
// type, is an arbitrary int
// that can be accessed later when the breakpoint gets hit
void Debugger::AddBreakpoint(void *address, int type) {
  Breakpoint *new_breakpoint = new Breakpoint;
  SIZE_T rwsize = 0;
  if (!ReadProcessMemory(child_handle, address, &(new_breakpoint->original_opcode), 1, &rwsize) ||
     (rwsize != 1)) {
    FATAL("Error reading target memory\n");
  }
  rwsize = 0;
  unsigned char cc = 0xCC;
  if (!WriteProcessMemory(child_handle, address, &cc, 1, &rwsize) || (rwsize != 1)) {
    FATAL("Error writing target memory\n");
  }
  FlushInstructionCache(child_handle, address, 1);
  new_breakpoint->address = address;
  new_breakpoint->type = type;
  breakpoints.push_back(new_breakpoint);
}

// damn it Windows, why don't you have a GetProcAddress
// that works on another process
DWORD Debugger::GetProcOffset(HMODULE module, const char *name) {
  char* base_of_dll = (char*)module;

  char* headers = (char*)malloc(4096);

  SIZE_T num_read;
  if (!ReadProcessMemory(child_handle, base_of_dll, headers, 4096, &num_read) ||
    (num_read != 4096))
  {
    FATAL("Error reading target memory\n");
  }

  DWORD pe_offset;
  pe_offset = *((DWORD *)(headers + 0x3C));
  char *pe = headers + pe_offset;
  DWORD signature = *((DWORD *)pe);
  if (signature != 0x00004550) {
    free(headers);
    return 0;
  }
  pe = pe + 0x18;
  WORD magic = *((WORD *)pe);
  DWORD exporttableoffset;
  DWORD exporttablesize;
  if (magic == 0x10b) {
    exporttableoffset = *(DWORD*)(pe + 96);
    exporttablesize = *(DWORD*)(pe + 100);
  } else if (magic == 0x20b) {
    exporttableoffset = *(DWORD *)(pe + 112);
    exporttablesize = *(DWORD*)(pe + 116);
  } else {
    free(headers);
    return 0;
  }

  if (!exporttableoffset) {
    free(headers);
    return 0;
  }

  char* exporttable = (char*)malloc(exporttablesize);
  if (!ReadProcessMemory(child_handle, base_of_dll + exporttableoffset, exporttable, exporttablesize, &num_read) ||
    (num_read != exporttablesize))
  {
    FATAL("Error reading target memory\n");
  }  

  DWORD numentries = *(DWORD *)(exporttable + 24);
  DWORD addresstableoffset = *(DWORD *)(exporttable + 28);
  DWORD nameptrtableoffset = *(DWORD *)(exporttable + 32);
  DWORD ordinaltableoffset = *(DWORD *)(exporttable + 36);

  addresstableoffset -= exporttableoffset;
  nameptrtableoffset -= exporttableoffset;
  ordinaltableoffset -= exporttableoffset;

  if ((addresstableoffset >= exporttablesize) ||
    (nameptrtableoffset >= exporttablesize) ||
    (ordinaltableoffset >= exporttablesize))
  {
    WARN("Didn't read all export information");
    free(headers);
    free(exporttable);
    return 0;
  }

  DWORD *nameptrtable = (DWORD *)(exporttable + nameptrtableoffset);
  WORD *ordinaltable = (WORD *)(exporttable + ordinaltableoffset);
  DWORD *addresstable = (DWORD *)(exporttable + addresstableoffset);

  DWORD i;
  DWORD found = 0;
  for (i = 0; i < numentries; i++) {
    DWORD nameoffset = nameptrtable[i] - exporttableoffset;
    if (nameoffset >= exporttablesize)
    {
      WARN("Didn't read all export information");
      break;
    }
    char *nameptr = exporttable + nameoffset;
    // printf("Name: %s\n", nameptr);
    if (strcmp(name, nameptr) == 0) {
      found = 1;
      break;
    }
  }

  if (!found) {
    free(headers);
    free(exporttable);
    return 0;
  }

  WORD oridnal = ordinaltable[i];
  DWORD offset = addresstable[oridnal];

  free(headers);
  free(exporttable);

  return offset;
}

void* Debugger::GetSymbolAddress(void* base_address, const char* symbol_name) {
  DWORD offset = GetProcOffset((HMODULE)base_address, symbol_name);
  if (!offset) return NULL;
  return (void*)((size_t)base_address + offset);
}

// Gets the registered safe exception handlers for the module
void Debugger::GetExceptionHandlers(size_t module_haeder, std::unordered_set <size_t>& handlers) {
  // only present on x86
  if (child_ptr_size != 4) return;

  DWORD size_of_image = GetImageSize((void *)module_haeder);

  char* modulebuf = (char*)malloc(size_of_image);
  SIZE_T num_read;
  if (!ReadProcessMemory(child_handle, (void *)module_haeder, modulebuf, size_of_image, &num_read) ||
    (num_read != size_of_image))
  {
    FATAL("Error reading target memory\n");
  }

  DWORD pe_offset;
  pe_offset = *((DWORD*)(modulebuf + 0x3C));
  char* pe = modulebuf + pe_offset;
  DWORD signature = *((DWORD*)pe);
  if (signature != 0x00004550) {
    free(modulebuf);
    return;
  }
  pe = pe + 0x18;
  WORD magic = *((WORD*)pe);
  DWORD lc_offset;
  DWORD lc_size;
  if (magic == 0x10b) {
    lc_offset = *(DWORD*)(pe + 176);
    lc_size = *(DWORD*)(pe + 180);
  } else if (magic == 0x20b) {
    lc_offset = *(DWORD*)(pe + 192);
    lc_size = *(DWORD*)(pe + 196);
  } else {
    free(modulebuf);
    return;
  }

  if (!lc_offset || (lc_size != 64)) {
    free(modulebuf);
    return;
  }

  char* lc = modulebuf + lc_offset;

  size_t seh_table_address;
  DWORD seh_count;
  if (magic == 0x10b) {
    seh_table_address = *(DWORD*)(lc + 64);
    seh_count = *(DWORD*)(lc + 68);
  } else if (magic == 0x20b) {
    seh_table_address = *(uint64_t*)(lc + 96);
    seh_count = *(DWORD*)(lc + 104);
  } else {
    free(modulebuf);
    return;
  }

  size_t seh_table_offset = seh_table_address - module_haeder;

  DWORD* seh_table = (DWORD *)(modulebuf + seh_table_offset);
  for (DWORD i = 0; i < seh_count; i++) {
    handlers.insert(module_haeder + seh_table[i]);
  }

  free(modulebuf);
}

// attempt to obtain the address of target function
// in various ways
char *Debugger::GetTargetAddress(HMODULE module) {
  char* base_of_dll = (char *)module;

  // if persist_offset is defined, use that
  if (target_offset) {
    return base_of_dll + target_offset;
  }

  DWORD offset = GetProcOffset(module, target_method.c_str());
  if (offset) {
    return (char *)module + offset;
  }

  // finally, try the debug symbols
  char *method_address = NULL;
  char base_name[MAX_PATH];
  GetModuleBaseNameA(child_handle,
                     module,
                     (LPSTR)(&base_name),
                     sizeof(base_name));

  char module_path[MAX_PATH];
  if (!GetModuleFileNameExA(child_handle,
                            module,
                            module_path,
                            sizeof(module_path)))
    return NULL;

  ULONG64 buffer[(sizeof(SYMBOL_INFO) +
    MAX_SYM_NAME * sizeof(TCHAR) +
    sizeof(ULONG64) - 1) /
    sizeof(ULONG64)];
  PSYMBOL_INFO pSymbol = (PSYMBOL_INFO)buffer;
  pSymbol->SizeOfStruct = sizeof(SYMBOL_INFO);
  pSymbol->MaxNameLen = MAX_SYM_NAME;
  SymInitialize(child_handle, NULL, false);
  DWORD64 sym_base_address = SymLoadModuleEx(child_handle,
                                             NULL,
                                             module_path,
                                             NULL,
                                             0,
                                             0,
                                             NULL,
                                             0);
  if (SymFromName(child_handle, target_method.c_str(), pSymbol)) {
    target_offset = (unsigned long)(pSymbol->Address - sym_base_address);
    method_address = base_of_dll + target_offset;
  }
  SymCleanup(child_handle);

  return method_address;
}

// called when a module gets loaded
void Debugger::OnModuleLoaded(void *module, char *module_name) {
  // printf("In on_module_loaded, name: %s, base: %p\n", module_name, module_info.lpBaseOfDll);

  if (target_function_defined && _stricmp(module_name, target_module.c_str()) == 0) {
    target_address = GetTargetAddress((HMODULE)module);
    if (!target_address) {
      FATAL("Error determining target method address\n");
    }

    AddBreakpoint(target_address, BREAKPOINT_TARGET);
  }
}

// called when a module gets unloaded
void Debugger::OnModuleUnloaded(void *module) { }

// reads numitems entries from stack in remote process
// from stack_addr
// into buffer
void Debugger::ReadStack(void *stack_addr, uint64_t *buffer, size_t numitems) {
  SIZE_T numrw = 0;
  if (child_ptr_size == 4) {
    uint32_t* buf32 = (uint32_t*)malloc(numitems * child_ptr_size);
    ReadProcessMemory(child_handle, stack_addr, buf32, numitems * child_ptr_size, &numrw);
    for (size_t i = 0; i < numitems; i++) {
      buffer[i] = ((uint64_t)buf32[i]);
    }
    free(buf32);
    return;
  }
  ReadProcessMemory(child_handle, stack_addr, buffer, numitems * child_ptr_size, &numrw);
}

// writes numitems entries to stack in remote process
// from buffer
// into stack_addr
void Debugger::WriteStack(void *stack_addr, uint64_t *buffer, size_t numitems) {
  SIZE_T numrw = 0;
  if (child_ptr_size == 4) {
    uint32_t *buf32 = (uint32_t *)malloc(numitems * child_ptr_size);
    for (size_t i = 0; i < numitems; i++) {
      buf32[i] = (uint32_t)(buffer[i]);
    }
    WriteProcessMemory(child_handle, stack_addr, buf32, numitems * child_ptr_size, &numrw);
    free(buf32);
    return;
  }
  WriteProcessMemory(child_handle, stack_addr, buffer, numitems * child_ptr_size, &numrw);
}

void Debugger::SetReturnAddress(size_t value) {
  RemoteWrite((void*)GetRegister(RSP), &value, child_ptr_size);
}

size_t Debugger::GetReturnAddress() {
  size_t ra;
  RemoteRead((void*)GetRegister(RSP), &ra, child_ptr_size);
  return ra;
}

void Debugger::GetFunctionArguments(uint64_t* arguments, size_t num_args, uint64_t sp, CallingConvention callconv) {
  RetrieveThreadContext();

  switch (callconv) {
#ifdef _WIN64
  case CALLCONV_DEFAULT:
  case CALLCONV_MICROSOFT_X64:
    if (num_args > 0) arguments[0] = lcContext.Rcx;
    if (num_args > 1) arguments[1] = lcContext.Rdx;
    if (num_args > 2) arguments[2] = lcContext.R8;
    if (num_args > 3) arguments[3] = lcContext.R9;
    if (num_args > 4) {
      ReadStack((void*)(sp + 5 * child_ptr_size), arguments + 4, num_args - 4);
    }
    break;
  case CALLCONV_CDECL:
    if (num_args > 0) {
      ReadStack((void*)(sp + child_ptr_size), arguments, num_args);
    }
    break;
  case CALLCONV_FASTCALL:
    if (num_args > 0) arguments[0] = lcContext.Rcx;
    if (num_args > 1) arguments[1] = lcContext.Rdx;
    if (num_args > 2) {
      ReadStack((void*)(sp + child_ptr_size), arguments + 2, num_args - 2);
    }
    break;
  case CALLCONV_THISCALL:
    if (num_args > 0) arguments[0] = lcContext.Rcx;
    if (num_args > 1) {
      ReadStack((void*)(sp + child_ptr_size), arguments + 1, num_args - 1);
    }
    break;
#else
  case CALLCONV_MICROSOFT_X64:
    FATAL("X64 callong convention not supported for 32-bit targets");
    break;
  case CALLCONV_DEFAULT:
  case CALLCONV_CDECL:
    if (num_args > 0) {
      ReadStack((void*)(sp + child_ptr_size), arguments, num_args);
    }
    break;
  case CALLCONV_FASTCALL:
    if (num_args > 0) arguments[0] = (uint64_t)lcContext.Ecx;
    if (num_args > 1) arguments[1] = (uint64_t)lcContext.Edx;
    if (num_args > 2) {
      ReadStack((void*)(sp + child_ptr_size), arguments + 2, num_args - 2);
    }
    break;
  case CALLCONV_THISCALL:
    if (num_args > 0) arguments[0] = (uint64_t)lcContext.Ecx;
    if (num_args > 1) {
      ReadStack((void*)(sp + child_ptr_size), arguments + 1, num_args - 1);
    }
    break;
#endif
  default:
    FATAL("Unknown calling convention");
  }
}

void Debugger::SetFunctionArguments(uint64_t* arguments, size_t num_args, uint64_t sp, CallingConvention callconv) {
  RetrieveThreadContext();

  switch (callconv) {
#ifdef _WIN64
  case CALLCONV_DEFAULT:
  case CALLCONV_MICROSOFT_X64:
    if (num_args > 0) lcContext.Rcx = (size_t)arguments[0];
    if (num_args > 1) lcContext.Rdx = (size_t)arguments[1];
    if (num_args > 2) lcContext.R8 = (size_t)arguments[2];
    if (num_args > 3) lcContext.R9 = (size_t)arguments[3];
    if (num_args > 4) {
      WriteStack((void*)(sp + 5 * child_ptr_size), arguments + 4, num_args - 4);
    }
    break;
  case CALLCONV_CDECL:
    if (num_args > 0) {
      WriteStack((void*)(sp + child_ptr_size), arguments, num_args);
    }
    break;
  case CALLCONV_FASTCALL:
    if (num_args > 0) lcContext.Rcx = (size_t)arguments[0];
    if (num_args > 1) lcContext.Rdx = (size_t)arguments[1];
    if (num_args > 3) {
      WriteStack((void*)(sp + child_ptr_size), arguments + 2, num_args - 2);
    }
    break;
  case CALLCONV_THISCALL:
    if (num_args > 0) lcContext.Rcx = (size_t)arguments[0];
    if (num_args > 3) {
      WriteStack((void*)(sp + child_ptr_size), arguments + 1, num_args - 1);
    }
    break;
#else
  case CALLCONV_MICROSOFT_X64:
    FATAL("X64 callong convention not supported for 32-bit targets");
    break;
  case CALLCONV_DEFAULT:
  case CALLCONV_CDECL:
    if (num_args > 0) {
      WriteStack((void*)(sp + child_ptr_size), arguments, num_args);
    }
    break;
  case CALLCONV_FASTCALL:
    if (num_args > 0) lcContext.Ecx = (size_t)arguments[0];
    if (num_args > 1) lcContext.Edx = (size_t)arguments[1];
    if (num_args > 3) {
      WriteStack((void*)(sp + child_ptr_size), arguments + 2, num_args - 2);
    }
    break;
  case CALLCONV_THISCALL:
    if (num_args > 0) lcContext.Ecx = (size_t)arguments[0];
    if (num_args > 3) {
      WriteStack((void*)(sp + child_ptr_size), arguments + 1, num_args - 1);
    }
    break;
#endif
  default:
    FATAL("Unknown calling convention");
  }

  SetThreadContext(GetThreadHandle(thread_id), &lcContext);
}

// called when the target method is reached
void Debugger::HandleTargetReachedInternal() {
  // printf("in OnTargetMethod\n");

  SIZE_T numrw = 0;

  saved_sp = (void *)GetRegister(RSP);

  saved_return_address = 0;
  ReadProcessMemory(child_handle, saved_sp, &saved_return_address, child_ptr_size, &numrw);

  if (loop_mode) {
    GetFunctionArguments(saved_args, target_num_args, (uint64_t)saved_sp, calling_convention);

    // todo store any target-specific additional context here
  }

  bool fast_ok = false;
#ifdef _WIN64
  if (loop_mode && fast_loop && child_ptr_size == 8 && target_num_args <= 4 &&
      (calling_convention == CALLCONV_DEFAULT || calling_convention == CALLCONV_MICROSOFT_X64) &&
      GetTranslatedAddress((size_t)target_address) == (size_t)target_address) {
    fast_ok = InitFastLoop();
  }
#endif

  if (!fast_ok) {
    // modify the return address on the stack so that an exception is triggered
    // when the target function finishes executing
    // another option would be to allocate a block of executable memory
    // and point return address over there, but this is quicker
    size_t return_address = PERSIST_END_EXCEPTION;
    WriteProcessMemory(child_handle, saved_sp, &return_address, child_ptr_size, &numrw);
  }

  if (!target_reached) {
    target_reached = true;
    OnTargetMethodReached();
  }
}

void Debugger::CleanupFastLoop() {
  fast_loop_active = false;
  if (fast_loop_ctrl) {
    UnmapViewOfFile(fast_loop_ctrl);
    fast_loop_ctrl = NULL;
  }
  if (fast_loop_section) {
    CloseHandle(fast_loop_section);
    fast_loop_section = NULL;
  }
  if (fast_loop_done_event) {
    CloseHandle(fast_loop_done_event);
    fast_loop_done_event = NULL;
  }
  fast_loop_ctrl_remote = NULL;
  fast_loop_stub_remote = NULL;
}

bool Debugger::InitFastLoop() {
#ifndef _WIN64
  return false;
#else
  CleanupFastLoop();

  typedef LONG (NTAPI *PFN_NtMapViewOfSection)(
      HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
      PSIZE_T, DWORD, ULONG, ULONG);
  static PFN_NtMapViewOfSection pNtMapViewOfSection =
      (PFN_NtMapViewOfSection)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
  if (!pNtMapViewOfSection) return false;

  fast_loop_section = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
  if (!fast_loop_section) return false;

  fast_loop_ctrl = (FastLoopControl *)MapViewOfFile(fast_loop_section, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
  if (!fast_loop_ctrl) {
    CleanupFastLoop();
    return false;
  }
  memset(fast_loop_ctrl, 0, sizeof(FastLoopControl));

  PVOID remote_base = NULL;
  SIZE_T view_size = 0;
  LONG status = pNtMapViewOfSection(
      fast_loop_section, child_handle, &remote_base, 0, 0, NULL,
      &view_size, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
  if (status < 0 || !remote_base) {
    CleanupFastLoop();
    return false;
  }
  fast_loop_ctrl_remote = remote_base;

  fast_loop_stub_remote = RemoteAllocate(4096, READWRITEEXECUTE);
  if (!fast_loop_stub_remote) {
    fast_loop_stub_remote = RemoteAllocate(4096, READEXECUTE);
  }
  if (!fast_loop_stub_remote) {
    CleanupFastLoop();
    return false;
  }

  fast_loop_ctrl->state = 0;
  fast_loop_ctrl->debugger_waiting = 0;
  fast_loop_ctrl->return_val = 0;
  fast_loop_ctrl->target_addr = (uint64_t)target_address;
  for (int i = 0; i < 4; i++) {
    fast_loop_ctrl->args[i] = (i < target_num_args && saved_args) ? saved_args[i] : 0;
  }
  fast_loop_ctrl->switch_to_thread_addr =
      (uint64_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SwitchToThread");
  fast_loop_ctrl->done_event_handle = 0;
  fast_loop_ctrl->set_event_addr = 0;

  fast_loop_done_event = CreateEventA(NULL, FALSE, FALSE, NULL);
  if (fast_loop_done_event) {
    HANDLE remote_event = NULL;
    if (DuplicateHandle(GetCurrentProcess(), fast_loop_done_event,
                        child_handle, &remote_event,
                        EVENT_MODIFY_STATE, FALSE, 0)) {
      fast_loop_ctrl->done_event_handle = (uint64_t)remote_event;
      fast_loop_ctrl->set_event_addr =
          (uint64_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetEvent");
    } else {
      CloseHandle(fast_loop_done_event);
      fast_loop_done_event = NULL;
    }
  }

  uint64_t ctrl_addr = (uint64_t)fast_loop_ctrl_remote;
  unsigned char stub[120] = {
    // 0x00: sub rsp, 0x20
    0x48, 0x83, 0xEC, 0x20,
    // 0x04 (wait_loop): mov r10, imm64(ctrl_addr)
    0x49, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,
    // 0x0E: xor r11d, r11d
    0x45, 0x31, 0xDB,
    // 0x11 (spin): mov eax, [r10]
    0x41, 0x8B, 0x02,
    // 0x14: cmp eax, 1
    0x83, 0xF8, 0x01,
    // 0x17: je do_run (+0x1B -> 0x34)
    0x74, 0x1B,
    // 0x19: pause
    0xF3, 0x90,
    // 0x1B: inc r11d
    0x41, 0xFF, 0xC3,
    // 0x1E: cmp r11d, 0x1000
    0x41, 0x81, 0xFB, 0x00, 0x10, 0x00, 0x00,
    // 0x25: jb spin (-22 -> 0x11)
    0x72, 0xEA,
    // 0x27: mov rax, [r10 + 0x38]
    0x49, 0x8B, 0x42, 0x38,
    // 0x2B: test rax, rax
    0x48, 0x85, 0xC0,
    // 0x2E: jz wait_loop (-44 -> 0x04)
    0x74, 0xD4,
    // 0x30: call rax
    0xFF, 0xD0,
    // 0x32: jmp wait_loop (-48 -> 0x04)
    0xEB, 0xD0,
    // 0x34 (do_run): mov rcx, [r10 + 0x18]
    0x49, 0x8B, 0x4A, 0x18,
    // 0x38: mov rdx, [r10 + 0x20]
    0x49, 0x8B, 0x52, 0x20,
    // 0x3C: mov r8, [r10 + 0x28]
    0x4D, 0x8B, 0x42, 0x28,
    // 0x40: mov r9, [r10 + 0x30]
    0x4D, 0x8B, 0x4A, 0x30,
    // 0x44: mov rax, [r10 + 0x10]
    0x49, 0x8B, 0x42, 0x10,
    // 0x48: call rax
    0xFF, 0xD0,
    // 0x4A: mov r10, imm64(ctrl_addr)
    0x49, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,
    // 0x54: mov [r10 + 0x08], rax
    0x49, 0x89, 0x42, 0x08,
    // 0x58: mov eax, 2
    0xB8, 0x02, 0x00, 0x00, 0x00,
    // 0x5D: xchg dword ptr [r10], eax (implicit LOCK full barrier)
    0x41, 0x87, 0x02,
    // 0x60: cmp dword ptr [r10 + 0x04], 0 (debugger_waiting)
    0x41, 0x83, 0x7A, 0x04, 0x00,
    // 0x65: je wait_loop (-99 -> 0x04)
    0x74, 0x9D,
    // 0x67: mov rcx, [r10 + 0x40] (done_event_handle)
    0x49, 0x8B, 0x4A, 0x40,
    // 0x6B: mov rax, [r10 + 0x48] (set_event_addr)
    0x49, 0x8B, 0x42, 0x48,
    // 0x6F: test rax, rax
    0x48, 0x85, 0xC0,
    // 0x72: jz wait_loop (-112 -> 0x04)
    0x74, 0x90,
    // 0x74: call rax (SetEvent)
    0xFF, 0xD0,
    // 0x76: jmp wait_loop (-116 -> 0x04)
    0xEB, 0x8C
  };
  memcpy(stub + 0x06, &ctrl_addr, 8);
  memcpy(stub + 0x4C, &ctrl_addr, 8);
  RemoteWrite(fast_loop_stub_remote, stub, sizeof(stub));

  RetrieveThreadContext(false);
  lcContext.Rip = (uint64_t)fast_loop_stub_remote;
  lcContext.Rsp = (uint64_t)saved_sp + 8;
  if (!SetThreadContext(GetThreadHandle(thread_id), &lcContext)) {
    CleanupFastLoop();
    return false;
  }
  fast_loop_active = true;
  return true;
#endif
}

DebuggerStatus Debugger::FastLoopWait(uint32_t timeout) {
  InterlockedExchange((volatile LONG *)&fast_loop_ctrl->state, 1);
  if (dbg_continue_needed) {
    ContinueDebugEvent(dbg_debug_event.dwProcessId,
                       dbg_debug_event.dwThreadId,
                       dbg_continue_status);
    dbg_continue_needed = false;
  }

  static volatile LONG timer_init = 0;
  if (InterlockedCompareExchange(&timer_init, 1, 0) == 0) {
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) {
      typedef UINT (WINAPI *PFN_timeBeginPeriod)(UINT);
      PFN_timeBeginPeriod pBegin = (PFN_timeBeginPeriod)GetProcAddress(winmm, "timeBeginPeriod");
      if (pBegin) pBegin(1);
    }
  }

  typedef HANDLE (NTAPI *PFN_DbgUiGetThreadDebugObject)(void);
  static PFN_DbgUiGetThreadDebugObject pDbgUiGetThreadDebugObject =
      (PFN_DbgUiGetThreadDebugObject)GetProcAddress(
          GetModuleHandleA("ntdll.dll"), "DbgUiGetThreadDebugObject");
  HANDLE debug_obj = pDbgUiGetThreadDebugObject ? pDbgUiGetThreadDebugObject() : NULL;
  bool can_event_wait = (fast_loop_done_event != NULL && debug_obj != NULL);

  uint64_t start_time = 0;
  uint32_t spins = 0;
  bool had_debug_event = false;
  LPDEBUG_EVENT DebugEv = &dbg_debug_event;
  bool alive = true;

  while (alive) {
    if (fast_loop_ctrl->state == 2) {
      target_return_value = fast_loop_ctrl->return_val;
      fast_loop_ctrl->state = 0;
      return DEBUGGER_TARGET_END;
    }

    uint32_t spin_limit = had_debug_event ? 64 : 1024;
    uint32_t poll_mask = had_debug_event ? 15 : 63;
    if (spins < spin_limit) {
      _mm_pause();
      spins++;
      if ((spins & poll_mask) != 0) continue;
    }

    if (start_time == 0) start_time = GetCurTime();
    uint64_t elapsed = GetCurTime() - start_time;
    if (elapsed >= timeout) {
      return DEBUGGER_HANGED;
    }

    if (spins >= spin_limit && can_event_wait) {
      InterlockedExchange((volatile LONG *)&fast_loop_ctrl->debugger_waiting, 1);
      if (fast_loop_ctrl->state == 2) {
        InterlockedExchange((volatile LONG *)&fast_loop_ctrl->debugger_waiting, 0);
        target_return_value = fast_loop_ctrl->return_val;
        fast_loop_ctrl->state = 0;
        return DEBUGGER_TARGET_END;
      }
      uint64_t rem = timeout - elapsed;
      DWORD wait_ms = (rem > 50) ? 50 : (DWORD)rem;
      HANDLE wait_handles[2] = { fast_loop_done_event, debug_obj };
      DWORD w = WaitForMultipleObjects(2, wait_handles, FALSE, wait_ms);
      InterlockedExchange((volatile LONG *)&fast_loop_ctrl->debugger_waiting, 0);

      if (fast_loop_ctrl->state == 2) {
        target_return_value = fast_loop_ctrl->return_val;
        fast_loop_ctrl->state = 0;
        return DEBUGGER_TARGET_END;
      }
      if (w == WAIT_OBJECT_0 + 1 || WaitForDebugEvent(DebugEv, 0)) {
        if (w == WAIT_OBJECT_0 + 1 && !WaitForDebugEvent(DebugEv, 0)) {
          continue;
        }
        had_debug_event = true;
        have_thread_context = false;
        have_full_context = false;
        dbg_continue_needed = true;
        dbg_continue_status = DBG_CONTINUE;
        thread_id = DebugEv->dwThreadId;

        DebuggerStatus ev_ret = ProcessDebugEvent(DebugEv, false, &alive);
        if (ev_ret != DEBUGGER_CONTINUE) {
          return ev_ret;
        }
        ContinueDebugEvent(DebugEv->dwProcessId, DebugEv->dwThreadId, dbg_continue_status);
        dbg_continue_needed = false;
        if (!alive) {
          CleanupProcessHandles();
          return DEBUGGER_PROCESS_EXIT;
        }
        spins = 0;
      }
      continue;
    }

    DWORD wait_ms = (spins < spin_limit) ? 0 : 1;
    if (WaitForDebugEvent(DebugEv, wait_ms)) {
      had_debug_event = true;
      have_thread_context = false;
      have_full_context = false;
      dbg_continue_needed = true;
      dbg_continue_status = DBG_CONTINUE;
      thread_id = DebugEv->dwThreadId;

      DebuggerStatus ev_ret = ProcessDebugEvent(DebugEv, false, &alive);
      if (ev_ret != DEBUGGER_CONTINUE) {
        return ev_ret;
      }
      ContinueDebugEvent(DebugEv->dwProcessId, DebugEv->dwThreadId, dbg_continue_status);
      dbg_continue_needed = false;
      if (!alive) {
        CleanupProcessHandles();
        return DEBUGGER_PROCESS_EXIT;
      }
      spins = 0;
      continue;
    }

  }
  CleanupProcessHandles();
  return DEBUGGER_PROCESS_EXIT;
}

// called every time the target method returns
void Debugger::HandleTargetEnded() {
  // printf("in OnTargetMethodEnded\n");

  target_return_value = GetRegister(RAX);

  if (loop_mode) {
    // restore params

    // Writing to lcContext directly to avoid calling 
    // SetThreadContext multiple times.
    // We don't need to RetrieveThreadContext() as it was done in 
    // GetRegister() above and we don't need to SetThreadContext
    // as it will be called by SetFunctionArguments below
#ifdef _WIN64
    lcContext.Rip = (size_t)target_address;
    lcContext.Rsp = (size_t)saved_sp;
#else
    lcContext.Eip = (size_t)target_address;
    lcContext.Esp = (size_t)saved_sp;
#endif

    // restore return address as it might have been overwritten by instrumentation
    SIZE_T numrw = 0;
    size_t return_address = PERSIST_END_EXCEPTION;
    WriteProcessMemory(child_handle, saved_sp, &return_address, child_ptr_size, &numrw);

    SetFunctionArguments(saved_args, target_num_args, (uint64_t)saved_sp, calling_convention);

    // todo restore any target-specific additional context here

  } else { /*  loop_mode == false */

    SetRegister(RIP, (size_t)saved_return_address);

    // restore target entry breakpoint
    // note that this time, the breakpoint address might be
    // in instrumented code
    // so we need to use translated address
    AddBreakpoint((void *)GetTranslatedAddress((size_t)target_address),
                  BREAKPOINT_TARGET);
  }
}

// called when process entrypoint gets reached
void Debugger::OnEntrypoint() {
  // printf("Entrypoint\n");

  HMODULE *module_handles = NULL;
  DWORD num_modules = GetLoadedModules(&module_handles);
  for (DWORD i = 0; i < num_modules; i++) {
    char base_name[MAX_PATH];
    GetModuleBaseNameA(child_handle, module_handles[i], (LPSTR)(&base_name), sizeof(base_name));
    if(trace_debug_events)
      printf("Debugger: Loaded module %s at %p\n", base_name, (void *)module_handles[i]);
    OnModuleLoaded((void *)module_handles[i], base_name);
  }
  if (module_handles) free(module_handles);

  child_entrypoint_reached = true;

  if (!inject_dll.empty()) {
    int wlen = MultiByteToWideChar(CP_UTF8, 0, inject_dll.c_str(), -1, NULL, 0);
    if (wlen <= 0) wlen = MultiByteToWideChar(CP_ACP, 0, inject_dll.c_str(), -1, NULL, 0);
    if (wlen > 0) {
      std::wstring wpath(wlen, L'\0');
      MultiByteToWideChar(CP_UTF8, 0, inject_dll.c_str(), -1, &wpath[0], wlen);
      size_t cb = wpath.size() * sizeof(wchar_t);
      void *rem = VirtualAllocEx(child_handle, NULL, cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
      if (rem) {
        SIZE_T written = 0;
        if (WriteProcessMemory(child_handle, rem, wpath.c_str(), cb, &written)) {
          LPTHREAD_START_ROUTINE pLoadLibW = (LPTHREAD_START_ROUTINE)GetProcAddress(
              GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
          if (pLoadLibW) {
            HANDLE ht = CreateRemoteThread(child_handle, NULL, 0, pLoadLibW, rem, 0, NULL);
            if (ht) CloseHandle(ht);
          }
        }
      }
    }
  }

  if (trace_debug_events) printf("Debugger: Process entrypoint reached\n");
}

// called when the debugger hits a breakpoint
int Debugger::HandleDebuggerBreakpoint(void *address) {
  int ret = BREAKPOINT_UNKNOWN;
  SIZE_T rwsize = 0;

  Breakpoint *breakpoint = NULL, *tmp_breakpoint;
  for (auto iter = breakpoints.begin(); iter != breakpoints.end(); iter++) {
    tmp_breakpoint = *iter;
    if (tmp_breakpoint->address == address) {
      breakpoint = tmp_breakpoint;
      breakpoints.erase(iter);
      break;
    }
  }

  if (!breakpoint) return ret;

  // restore address
  if (!WriteProcessMemory(child_handle, address, &breakpoint->original_opcode, 1, &rwsize) ||
     (rwsize != 1))
  {
    FATAL("Error writing child memory\n");
  }
  FlushInstructionCache(child_handle, address, 1);
  // restore context
  CONTEXT lcContext;
  lcContext.ContextFlags = CONTEXT_CONTROL;
  HANDLE thread_handle = GetThreadHandle(thread_id);
  GetThreadContext(thread_handle, &lcContext);
#ifdef _WIN64
  lcContext.Rip--;
#else
  lcContext.Eip--;
#endif
  SetThreadContext(thread_handle, &lcContext);
  // handle breakpoint
  switch (breakpoint->type) {
  case BREAKPOINT_ENTRYPOINT:
    OnEntrypoint();
    break;
  case BREAKPOINT_TARGET:
    if (trace_debug_events) printf("Target method reached\n");
    HandleTargetReachedInternal();
    break;
  default:
    break;
  }

  // return the brekpoint type
  ret = breakpoint->type;

  // delete the breakpoint object
  free(breakpoint);

  return ret;
}

// called when a dll gets loaded
void Debugger::HandleDllLoadInternal(LOAD_DLL_DEBUG_INFO *LoadDll) {
  // Don't do anything until the processentrypoint is reached.
  // Before that time we can't do much anyway, a lot of calls are going to fail
  // Modules loaded before entrypoint is reached are going to be enumerated at that time
  if (child_entrypoint_reached) {
    char filename[MAX_PATH];
    GetFinalPathNameByHandleA(LoadDll->hFile, (LPSTR)(&filename), sizeof(filename), 0);
    char *base_name = strrchr(filename, '\\');
    if (base_name) base_name += 1;
    else base_name = filename;
    if (trace_debug_events)
      printf("Debugger: Loaded module %s at %p\n",
        base_name,
        (void *)LoadDll->lpBaseOfDll);
    OnModuleLoaded(LoadDll->lpBaseOfDll, base_name);
  }
}

// called when a process gets created
// or attached to
void Debugger::OnProcessCreated() {
  CREATE_PROCESS_DEBUG_INFO *info = &dbg_debug_event.u.CreateProcessInfo;

  if (attach_mode) {
    // assume entrypoint has been reached already
    child_handle = info->hProcess;
    child_thread_handle = info->hThread;
    child_entrypoint_reached = true;
    GetProcessPlatform();

    // In case of attaching to an existing process
    // the dll load event for the main module
    // will *not* be generated.
    // Handle the main module load below
    char filename[MAX_PATH];
    GetFinalPathNameByHandleA(info->hFile, (LPSTR)(&filename), sizeof(filename), 0);
    char* base_name = strrchr(filename, '\\');
    if (base_name) base_name += 1;
    else base_name = filename;
    if (trace_debug_events)
      printf("Debugger: Loaded module %s at %p\n",
        base_name,
        (void*)info->lpBaseOfImage);
    OnModuleLoaded(info->lpBaseOfImage, base_name);

  } else {
    // add a brekpoint to the process entrypoint
    void *entrypoint = GetModuleEntrypoint(info->lpBaseOfImage);
    AddBreakpoint(entrypoint, BREAKPOINT_ENTRYPOINT);
  }
}

// called when an exception in the target occurs
DebuggerStatus Debugger::HandleExceptionInternal(EXCEPTION_RECORD *exception_record)
{
  CreateException(exception_record, &last_exception);

  // note: instrumentation could have placed breakpoints
  // on the same addresses as debugger
  // handle one-time debugger breakpoints first
  if ((exception_record->ExceptionCode == EXCEPTION_BREAKPOINT) ||
      (exception_record->ExceptionCode == 0x4000001f))
  {
    void *address = exception_record->ExceptionAddress;
    // printf("Breakpoint at address %p\n", address);
    int breakpoint_type = HandleDebuggerBreakpoint(address);
    if (breakpoint_type == BREAKPOINT_TARGET) {
      return DEBUGGER_TARGET_START;
    } else if (breakpoint_type != BREAKPOINT_UNKNOWN) {
      return DEBUGGER_CONTINUE;
    }
  }

  // check if cleient can handle it
  if (OnException(&last_exception)) {
    return DEBUGGER_CONTINUE;
  }

  // don't print exceptions handled by clients
  if (trace_debug_events)
    printf("Debugger: Exception %x at address %p\n",
      exception_record->ExceptionCode,
      exception_record->ExceptionAddress);

  switch (exception_record->ExceptionCode)
  {
  case EXCEPTION_BREAKPOINT:
  case 0x4000001f: //STATUS_WX86_BREAKPOINT
    // not handled above
    dbg_continue_status = DBG_EXCEPTION_NOT_HANDLED;
    return DEBUGGER_CONTINUE;

  case EXCEPTION_ACCESS_VIOLATION: {
    if (target_function_defined && 
       ((size_t)exception_record->ExceptionAddress == PERSIST_END_EXCEPTION))
    {
      if (trace_debug_events) printf("Debugger: Persistence method ended\n");
      HandleTargetEnded();
      return DEBUGGER_TARGET_END;
    } else {
      // Debug(&DebugEv->u.Exception.ExceptionRecord);
      dbg_continue_status = DBG_EXCEPTION_NOT_HANDLED;
      return DEBUGGER_CRASHED;
    }
    break;
  }

  case EXCEPTION_ILLEGAL_INSTRUCTION:
  case EXCEPTION_PRIV_INSTRUCTION:
  case EXCEPTION_INT_DIVIDE_BY_ZERO:
  case EXCEPTION_STACK_OVERFLOW:
  case STATUS_HEAP_CORRUPTION:
  case STATUS_STACK_BUFFER_OVERRUN:
  case STATUS_FATAL_APP_EXIT:
    dbg_continue_status = DBG_EXCEPTION_NOT_HANDLED;
    return DEBUGGER_CRASHED;
    break;

  default:
    if (trace_debug_events)
      printf("Unhandled exception %x\n", exception_record->ExceptionCode);
    dbg_continue_status = DBG_EXCEPTION_NOT_HANDLED;
    return DEBUGGER_CONTINUE;
  }
}

DebuggerStatus Debugger::ProcessDebugEvent(LPDEBUG_EVENT DebugEv, bool killing, bool *alive) {
  DebuggerStatus ret;
  switch (DebugEv->dwDebugEventCode)
  {
  case EXCEPTION_DEBUG_EVENT:
    if (!killing) {
      ret = HandleExceptionInternal(&DebugEv->u.Exception.ExceptionRecord);
      if (ret == DEBUGGER_CRASHED) {
        CaptureCrashInfo(&last_exception);
        OnCrashed(&last_exception);
      }
      if (ret != DEBUGGER_CONTINUE) return ret;
    } else {
      dbg_continue_status = DBG_EXCEPTION_NOT_HANDLED;
    }
    break;

  case CREATE_THREAD_DEBUG_EVENT:
    break;

  case CREATE_PROCESS_DEBUG_EVENT: {
    if (trace_debug_events) printf("Debugger: Process created or attached\n");
    OnProcessCreated();
    CloseHandle(DebugEv->u.CreateProcessInfo.hFile);
    break;
  }

  case EXIT_THREAD_DEBUG_EVENT:
    {
      auto it = thread_handles.find(DebugEv->dwThreadId);
      if (it != thread_handles.end()) {
        if (it->second) CloseHandle(it->second);
        if (cached_tid == DebugEv->dwThreadId) {
          cached_tid = 0;
          cached_thread_handle = NULL;
        }
        thread_handles.erase(it);
      }
    }
    break;

  case EXIT_PROCESS_DEBUG_EVENT: {
    DWORD exit_code = DebugEv->u.ExitProcess.dwExitCode;
    if (trace_debug_events) {
      printf("Debugger: Process exit (code=0x%08lx)\n", (unsigned long)exit_code);
    }
    if (!killing && exit_code == 0xE06D7363u) {
      static bool warned_cxx_exit = false;
      if (!warned_cxx_exit) {
        warned_cxx_exit = true;
        WARN("Target exited with unhandled MSVC C++ exception (0xE06D7363); ensure -generate_unwind is enabled for x64 C++ modules\n");
      }
    }
    OnProcessExit();
    *alive = false;
    break;
  }

  case LOAD_DLL_DEBUG_EVENT: {
    if(!killing) HandleDllLoadInternal(&DebugEv->u.LoadDll);
    CloseHandle(DebugEv->u.LoadDll.hFile);
    break;
  }

  case UNLOAD_DLL_DEBUG_EVENT:
    if (trace_debug_events)
      printf("Debugger: Unloaded module from %p\n", DebugEv->u.UnloadDll.lpBaseOfDll);
    OnModuleUnloaded(DebugEv->u.UnloadDll.lpBaseOfDll);
    break;

  default:
    break;
  }
  return DEBUGGER_CONTINUE;
}

// standard debugger loop that listens to events in the target process
DebuggerStatus Debugger::DebugLoop(uint32_t timeout, bool killing)
{
  DebuggerStatus ret;
  bool alive = true;

  if (dbg_continue_needed) {
    ContinueDebugEvent(dbg_debug_event.dwProcessId,
      dbg_debug_event.dwThreadId,
      dbg_continue_status);
  }

  LPDEBUG_EVENT DebugEv = &dbg_debug_event;

  while (alive)
  {
    have_thread_context = false;
    have_full_context = false;

    uint64_t begin_time = GetCurTime();
    BOOL wait_ret = WaitForDebugEvent(DebugEv, 100);
    uint64_t end_time = GetCurTime();

    uint64_t time_elapsed = end_time - begin_time;
    timeout = ((uint64_t)timeout >= time_elapsed) ? timeout - (uint32_t)time_elapsed : 0;

    // printf("timeout: %u\n", timeout);
    // printf("time: %lld\n", get_cur_time_us());

    if (wait_ret) {
      dbg_continue_needed = true;
    } else {
      dbg_continue_needed = false;
    }

    if (timeout == 0) return DEBUGGER_HANGED;

    if (!wait_ret) {
      //printf("WaitForDebugEvent returned 0\n");
      continue;
    }

    dbg_continue_status = DBG_CONTINUE;

    thread_id = DebugEv->dwThreadId;

    // printf("eventCode: %x\n", DebugEv->dwDebugEventCode);

    ret = ProcessDebugEvent(DebugEv, killing, &alive);
    if (ret != DEBUGGER_CONTINUE) return ret;

    ContinueDebugEvent(DebugEv->dwProcessId,
      DebugEv->dwThreadId,
      dbg_continue_status);
  }

  if (!killing) {
    CleanupProcessHandles();
  }
  return DEBUGGER_PROCESS_EXIT;
}

// starts the target process
void Debugger::StartProcess(char *cmd) {
  dbg_continue_needed = false;

  STARTUPINFOA si;
  STARTUPINFOEXA si_ex;
  LPSTARTUPINFOA si_ptr;
  LPSTARTUPINFOA si_basic_ptr;
  LPPROC_THREAD_ATTRIBUTE_LIST attr_list_buf = NULL;

  DWORD creation_flags = DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS;

  PROCESS_INFORMATION pi;
  HANDLE hJob = NULL;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_limit;

  DeleteBreakpoints();
  ClearThreadHandles();
  CleanupFastLoop();
  if (job_handle) {
    CloseHandle(job_handle);
    job_handle = NULL;
  }

  if (sinkhole_stds && devnul_handle == INVALID_HANDLE_VALUE) {
    devnul_handle = CreateFile(
      "nul",
      GENERIC_READ | GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE,
      NULL,
      OPEN_EXISTING,
      0,
      NULL);

    if (devnul_handle == INVALID_HANDLE_VALUE) {
      FATAL("Unable to open the nul device.");
    }
  }
  BOOL inherit_handles = TRUE;

  if (force_dep) {
    ZeroMemory(&si_ex, sizeof(si_ex));
    si_ex.StartupInfo.cb = sizeof(si_ex);

    creation_flags |= EXTENDED_STARTUPINFO_PRESENT;

    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    if (attr_size == 0) {
      FATAL("Error getting attribute list size");
    }

    attr_list_buf = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
    if (!InitializeProcThreadAttributeList(attr_list_buf, 1, 0, &attr_size)) {
      FATAL("Error in InitializeProcThreadAttributeList");
    }

    DWORD flags = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE;
    size_t flags_size = sizeof(flags);

    if (!UpdateProcThreadAttribute(attr_list_buf,
      0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
      &flags, flags_size, NULL, NULL))
    {
      FATAL("Error in UpdateProcThreadAttribute");
    }

    si_ex.lpAttributeList = attr_list_buf;

    si_ptr = (LPSTARTUPINFOA)&si_ex;
    si_basic_ptr = &si_ex.StartupInfo;
  } else {
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si_ptr = &si;
    si_basic_ptr = &si;
  }

  if (sinkhole_stds) {
    si_basic_ptr->hStdOutput = si_basic_ptr->hStdError = devnul_handle;
    si_basic_ptr->dwFlags |= STARTF_USESTDHANDLES;
  } else {
    inherit_handles = FALSE;
  }

  ZeroMemory(&pi, sizeof(pi));

  if (mem_limit || cpu_aff) {
    hJob = CreateJobObject(NULL, NULL);
    if (hJob == NULL) {
      FATAL("CreateJobObject failed, GLE=%d.\n", GetLastError());
    }

    ZeroMemory(&job_limit, sizeof(job_limit));
    if (mem_limit) {
      job_limit.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
      job_limit.ProcessMemoryLimit = (size_t)(mem_limit * 1024 * 1024);
    }

    if (cpu_aff) {
      job_limit.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_AFFINITY;
      job_limit.BasicLimitInformation.Affinity = (DWORD_PTR)cpu_aff;
    }

    if (!SetInformationJobObject(
      hJob,
      JobObjectExtendedLimitInformation,
      &job_limit,
      sizeof(job_limit)
    )) {
      FATAL("SetInformationJobObject failed, GLE=%d.\n", GetLastError());
    }
  }

  if (!CreateProcessA(NULL,
                      cmd,
                      NULL,
                      NULL,
                      inherit_handles,
                      creation_flags,
                      NULL,
                      NULL,
                      si_ptr,
                      &pi))
  {
    FATAL("CreateProcess failed, GLE=%d.\n", GetLastError());
  }

  if (attr_list_buf) {
    DeleteProcThreadAttributeList(attr_list_buf);
    free(attr_list_buf);
  }

  child_handle = pi.hProcess;
  child_thread_handle = pi.hThread;
  child_entrypoint_reached = false;
  target_reached = false;
  have_thread_context = false;
  have_full_context = false;

  if (mem_limit || cpu_aff) {
    job_handle = hJob;
    if (!AssignProcessToJobObject(hJob, child_handle)) {
      FATAL("AssignProcessToJobObject failed, GLE=%d.\n", GetLastError());
    }
  }

  GetProcessPlatform();
}

void Debugger::GetProcessPlatform() {
  BOOL wow64current, wow64remote;
  if (!IsWow64Process(child_handle, &wow64remote)) {
    FATAL("IsWow64Process failed");
  }
  if (wow64remote) {
    wow64_target = 1;
    child_ptr_size = 4;
    if (calling_convention == CALLCONV_DEFAULT) {
      calling_convention = CALLCONV_CDECL;
    }
  }
  if (!IsWow64Process(GetCurrentProcess(), &wow64current)) {
    FATAL("IsWow64Process failed");
  }
  // Will probably fail before we reach this, but oh well
  if (sizeof(void*) < child_ptr_size) {
    FATAL("64-bit build is needed to run 64-bit targets\n");
  }
}

void Debugger::CleanupProcessHandles() {
  if (child_handle) {
    CloseHandle(child_handle);
    child_handle = NULL;
  }
  if (child_thread_handle) {
    CloseHandle(child_thread_handle);
    child_thread_handle = NULL;
  }
  ClearThreadHandles();
  CleanupFastLoop();
  if (job_handle) {
    CloseHandle(job_handle);
    job_handle = NULL;
  }
  have_thread_context = false;
  have_full_context = false;
  DeleteBreakpoints();
}

// kills the target process
// (if not dead already)
DebuggerStatus Debugger::Kill() {
  if (!child_handle) return DEBUGGER_PROCESS_EXIT;

  TerminateProcess(child_handle, 0);
  
  dbg_last_status = DebugLoop(0xFFFFFFFFUL, true);
  if (dbg_last_status != DEBUGGER_PROCESS_EXIT) {
    FATAL("Error killing target process\n");
  }

  CleanupProcessHandles();

  return dbg_last_status;
}

// attaches to an active process
DebuggerStatus Debugger::Attach(unsigned int pid, uint32_t timeout) {
  attach_mode = true;

  if (!DebugActiveProcess(pid)) {
    DWORD error_code = GetLastError();
    

    if(error_code == 5) {
      HANDLE hToken = NULL;
      LUID luid;
      TOKEN_PRIVILEGES tp;
      
      if(!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        FATAL("OpenProcessToken() failed, error code = %d\n", GetLastError());
      }
      
      if(!LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) {
        FATAL("LookupPrivilegeValueA() failed, error code = %d\n", GetLastError());
      }
      
      tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      tp.Privileges[0].Luid = luid;
      tp.PrivilegeCount = 1;
      
      if(!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        FATAL("AdjustTokenPrivileges() failed, error code = %d\n", GetLastError());
      }
      
      if(!DebugActiveProcess(pid)) {
        FATAL("Could not attach to the process.\n"
              "Make sure the process exists and you have permissions to debug it.\n");
      }
      
    } else {
      FATAL("DebugActiveProcess() failed, error code = %d\n", error_code);
    }
  }

  dbg_last_status = DEBUGGER_ATTACHED;

  return Continue(timeout);
}

// starts the process and waits for the next event
DebuggerStatus Debugger::Run(char *cmd, uint32_t timeout) {
  attach_mode = false;

  StartProcess(cmd);

  return Continue(timeout);
}

DebuggerStatus Debugger::Run(int argc, char **argv, uint32_t timeout) {
    char* cmd = NULL;
    cmd = ArgvToCmd(argc, argv);

    DebuggerStatus ret_dbg_status = Run(cmd, timeout);
    free(cmd);

    return ret_dbg_status;
}

// continues after Run() or previous Continue()
// return with a non-terminal status
DebuggerStatus Debugger::Continue(uint32_t timeout) {
  if (!child_handle && (dbg_last_status != DEBUGGER_ATTACHED))
    return DEBUGGER_PROCESS_EXIT;

  if (loop_mode && (dbg_last_status == DEBUGGER_TARGET_END)) {
    // saves us a breakpoint
    dbg_last_status = DEBUGGER_TARGET_START;
    return dbg_last_status;
  }

  if (fast_loop_active) {
    dbg_last_status = FastLoopWait(timeout);
  } else {
    dbg_last_status = DebugLoop(timeout);
  }

  if (dbg_last_status == DEBUGGER_PROCESS_EXIT) {
    CloseHandle(child_handle);
    CloseHandle(child_thread_handle);
    ClearThreadHandles();
    CleanupFastLoop();
    child_handle = NULL;
    child_thread_handle = NULL;
  }

  return dbg_last_status;
}

// initializes options from command line
void Debugger::Init(int argc, char **argv) {
  have_thread_context = false;
  sinkhole_stds = false;
  mem_limit = 0;
  cpu_aff = 0;

  attach_mode = false;
  trace_debug_events = false;
  loop_mode = false;
  target_function_defined = false;

  target_return_value = 0;

  child_handle = NULL;
  child_thread_handle = NULL;

  target_module[0] = 0;
  target_method[0] = 0;
  target_offset = 0;
  saved_args = NULL;
  target_num_args = 0;
  calling_convention = CALLCONV_DEFAULT;
  target_address = NULL;

  char *option;

  trace_debug_events = GetBinaryOption("-trace_debug_events",
                                       argc, argv,
                                       trace_debug_events);

  option = GetOption("-target_module", argc, argv);
  if (option) target_module = option;

  option = GetOption("-target_method", argc, argv);
  if (option) target_method = option;

  option = GetOption("-inject_dll", argc, argv);
  if (option) inject_dll = option;

  loop_mode = GetBinaryOption("-loop", argc, argv, loop_mode);
  fast_loop = GetBinaryOption("-fast_loop", argc, argv, true);

  option = GetOption("-nargs", argc, argv);
  if (option) target_num_args = atoi(option);

  option = GetOption("-target_offset", argc, argv);
  if (option) target_offset = strtoul(option, NULL, 0);

  option = GetOption("-callconv", argc, argv);
  if (option) {
    if (strcmp(option, "stdcall") == 0)
      calling_convention = CALLCONV_CDECL;
    else if (strcmp(option, "fastcall") == 0)
      calling_convention = CALLCONV_FASTCALL;
    else if (strcmp(option, "thiscall") == 0)
      calling_convention = CALLCONV_THISCALL;
    else if (strcmp(option, "ms64") == 0)
      calling_convention = CALLCONV_MICROSOFT_X64;
    else
      FATAL("Unknown calling convention");
  }

  force_dep = GetBinaryOption("-force_dep", argc, argv, false);

  // check if we are running in persistence mode
  if (target_module[0] || target_offset || target_method[0]) {
    target_function_defined = true;
    if ((target_module[0] == 0) || ((target_offset == 0) && (target_method[0] == 0))) {
      FATAL("target_module and either target_offset or target_method must be specified together\n");
    }
  }

  if (loop_mode && !target_function_defined) {
    FATAL("Target function needs to be defined to use the loop mode\n");
  }

  if (target_num_args) {
    saved_args = (uint64_t *)malloc(target_num_args * sizeof(uint64_t));
  }

  // get allocation granularity
  SYSTEM_INFO system_info;
  GetSystemInfo(&system_info);
  allocation_granularity = system_info.dwAllocationGranularity;
}
