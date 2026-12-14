#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Shared memory configuration matching Jackalope's SampleDelivery (SHM)
static constexpr uint32_t MAX_SAMPLE_SIZE = 1000000;
static constexpr size_t SHM_SIZE = 4 + MAX_SAMPLE_SIZE;
static constexpr uint32_t DOCEX_REUSE_INTERVAL = 300;

// MSO.DLL ordinal exports (verified on 16.0.20527.20194 and 16.0.20729.20052)
static constexpr uintptr_t ORD_DOCEX_GET_SUPPORTED_FMTS = 63217; // void __cdecl MsoGetSupportedDocExFormats(unsigned long*)
static constexpr uintptr_t ORD_DOCEX_CREATE             = 33276; // long __cdecl MsoHrCreateDocExporter(ulong, IMsoDocExporter**, IMsoDocExporterSite*, wchar_t const*)
static constexpr uintptr_t ORD_DOCEX_REUSE              = 7423;  // long __cdecl MsoHrPrepareDocExporterForReuse(IUnknown*)

using FnGetSupportedFmts = void(__cdecl *)(unsigned long *);
using FnDocExCreate      = long(__cdecl *)(unsigned long, void **, void *, const wchar_t *);
using FnDocExReuse       = long(__cdecl *)(void *);
using FnHrCreateDoc      = long(__cdecl *)(void *, const wchar_t *);
using FnHrAddPageFromEmf = long(__cdecl *)(void *, HENHMETAFILE);
using FnHrFinalize       = long(__cdecl *)(void *);

static unsigned char *g_shm_data = nullptr;
static bool g_use_shared_memory = false;
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];

static FnDocExCreate g_docex_create = nullptr;
static FnDocExReuse  g_docex_reuse  = nullptr;

static void *g_pex = nullptr;
static wchar_t g_out_path[MAX_PATH] = {};
static wchar_t g_tmp_dir[MAX_PATH] = {};
static wchar_t g_custom_tmp_dir[MAX_PATH] = {};
static uint32_t g_pages_since_reuse = 0;
static uint32_t g_consec_errors = 0;
static unsigned long g_doc_fmt = 1;     // 1 = PDF, 2 = XPS
static bool g_alternate_fmt = false;    // /fmt:both alternates PDF & XPS on reset
static uint32_t g_reset_count = 0;

struct StubDocExporterSite {
  void **vtbl;
  static long __stdcall Stub0(void *, void *, void *, void *) { return S_OK; }
  static void **GetVtbl() {
    static void *vt[32] = {};
    if (!vt[0]) {
      for (int i = 0; i < 32; ++i) vt[i] = reinterpret_cast<void *>(&Stub0);
    }
    return vt;
  }
  StubDocExporterSite() : vtbl(GetVtbl()) {}
};

static StubDocExporterSite g_site;

// Track and delete any Content.MSO\ temporary files created during fuzzing
using FnCreateFileW = HANDLE(WINAPI *)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static FnCreateFileW g_orig_CreateFileW = nullptr;
static constexpr int MAX_TRACKED_MSO_TMP = 32;
static wchar_t g_mso_tmp_files[MAX_TRACKED_MSO_TMP][MAX_PATH];
static int g_mso_tmp_count = 0;
static CRITICAL_SECTION g_tmp_cs;
static bool g_tmp_cs_init = false;

static HANDLE WINAPI HookCreateFileW(LPCWSTR fn, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa,
                                     DWORD disp, DWORD fl, HANDLE tmpl) {
  const bool is_mso_cache = (fn && wcsstr(fn, L"Content.MSO\\") != nullptr);
  if (is_mso_cache) {
    sh |= FILE_SHARE_DELETE;
  }
  HANDLE r = g_orig_CreateFileW(fn, acc, sh, sa, disp, fl, tmpl);
  if (r != INVALID_HANDLE_VALUE && is_mso_cache && g_tmp_cs_init) {
    EnterCriticalSection(&g_tmp_cs);
    if (g_mso_tmp_count < MAX_TRACKED_MSO_TMP) {
      bool found = false;
      for (int i = 0; i < g_mso_tmp_count; ++i) {
        if (_wcsicmp(g_mso_tmp_files[i], fn) == 0) {
          found = true;
          break;
        }
      }
      if (!found) {
        wcsncpy(g_mso_tmp_files[g_mso_tmp_count], fn, MAX_PATH - 1);
        g_mso_tmp_files[g_mso_tmp_count][MAX_PATH - 1] = L'\0';
        ++g_mso_tmp_count;
      }
    }
    LeaveCriticalSection(&g_tmp_cs);
  }
  return r;
}

static void cleanup_mso_tmp_files() {
  if (!g_tmp_cs_init) return;
  EnterCriticalSection(&g_tmp_cs);
  for (int i = 0; i < g_mso_tmp_count; ++i) {
    DeleteFileW(g_mso_tmp_files[i]);
  }
  g_mso_tmp_count = 0;
  LeaveCriticalSection(&g_tmp_cs);
}

static void install_mso_tmp_cleanup_hook() {
  InitializeCriticalSection(&g_tmp_cs);
  g_tmp_cs_init = true;

  HMODULE mods[512];
  DWORD cb = 0;
  if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cb)) return;
  HMODULE self = nullptr;
  GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                     reinterpret_cast<LPCWSTR>(&install_mso_tmp_cleanup_hook), &self);
  for (DWORD i = 0; i < cb / sizeof(HMODULE); ++i) {
    if (mods[i] == self) continue;
    wchar_t mod_name[MAX_PATH] = {};
    if (!GetModuleBaseNameW(GetCurrentProcess(), mods[i], mod_name, MAX_PATH)) continue;
    if (_wcsicmp(mod_name, L"MSO.DLL") != 0 && _wcsnicmp(mod_name, L"Mso", 3) != 0) continue;
    auto *base = reinterpret_cast<uint8_t *>(mods[i]);
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
    auto *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
    auto &dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) continue;
    auto *imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(base + dir.VirtualAddress);
    for (; imp->Name; ++imp) {
      if (!imp->OriginalFirstThunk || !imp->FirstThunk) continue;
      auto *orig = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imp->OriginalFirstThunk);
      auto *thunk = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imp->FirstThunk);
      for (; orig->u1.AddressOfData; ++orig, ++thunk) {
        if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) continue;
        auto *ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(base + orig->u1.AddressOfData);
        if (strcmp(ibn->Name, "CreateFileW") == 0) {
          DWORD oldp = 0;
          if (VirtualProtect(&thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &oldp)) {
            if (!g_orig_CreateFileW) {
              g_orig_CreateFileW = reinterpret_cast<FnCreateFileW>(thunk->u1.Function);
            }
            thunk->u1.Function = reinterpret_cast<ULONG_PTR>(&HookCreateFileW);
            VirtualProtect(&thunk->u1.Function, sizeof(void *), oldp, &oldp);
          }
        }
      }
    }
  }
}

static bool setup_shmem(const char *name) {
  HANDLE map_file = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
  if (!map_file) return false;
  g_shm_data = static_cast<unsigned char *>(
      MapViewOfFile(map_file, FILE_MAP_ALL_ACCESS, 0, 0, SHM_SIZE));
  if (!g_shm_data) {
    CloseHandle(map_file);
    return false;
  }
  return true;
}

static bool reset_docex_doc() {
  if (g_pex) {
    auto **vt_old = *reinterpret_cast<void ***>(g_pex);
    reinterpret_cast<FnHrFinalize>(vt_old[13])(g_pex);
    if (g_docex_reuse) g_docex_reuse(g_pex);
    static_cast<IUnknown *>(g_pex)->Release();
    g_pex = nullptr;
  }
  if (g_out_path[0]) DeleteFileW(g_out_path);
  if (!g_docex_create) return false;

  unsigned long fmt = g_alternate_fmt ? ((g_reset_count & 1u) ? 2ul : 1ul) : g_doc_fmt;
  ++g_reset_count;
  swprintf(g_out_path, MAX_PATH, L"%lsmso_docex_fuzz_%lu.%ls",
           g_tmp_dir, GetCurrentProcessId(), (fmt == 2ul) ? L"xps" : L"pdf");
  DeleteFileW(g_out_path);

  if (g_docex_create(fmt, &g_pex, &g_site, L"Word") < 0 || !g_pex) {
    g_pex = nullptr;
    return false;
  }
  auto **vt = *reinterpret_cast<void ***>(g_pex);
  long hr = reinterpret_cast<FnHrCreateDoc>(vt[3])(g_pex, g_out_path);
  g_pages_since_reuse = 0;
  g_consec_errors = 0;
  if (hr < 0) {
    static_cast<IUnknown *>(g_pex)->Release();
    g_pex = nullptr;
    DeleteFileW(g_out_path);
    return false;
  }
  return true;
}

// Exported Jackalope fuzz target function.
// Loops inside WINWORD.EXE /q /n /Embedding via TinyInst -target_module mso_docex_harness.dll -target_method fuzz
extern "C" __declspec(dllexport) void fuzz(char *arg) {
  uint32_t sample_size = 0;

  if (g_use_shared_memory) {
    if (!g_shm_data) return;
    sample_size = *reinterpret_cast<uint32_t *>(g_shm_data);
    if (sample_size > MAX_SAMPLE_SIZE) sample_size = MAX_SAMPLE_SIZE;
    if (sample_size == 0) return;
    memcpy(g_sample_buf, g_shm_data + sizeof(uint32_t), sample_size);
  } else if (arg && *arg) {
    FILE *fp = fopen(arg, "rb");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) {
      fclose(fp);
      return;
    }
    sample_size = static_cast<uint32_t>(sz > static_cast<long>(MAX_SAMPLE_SIZE) ? MAX_SAMPLE_SIZE : sz);
    size_t nread = fread(g_sample_buf, 1, sample_size, fp);
    fclose(fp);
    sample_size = static_cast<uint32_t>(nread);
    if (sample_size == 0) return;
  } else {
    return;
  }

  // Fast EMF header pre-filter: skip non-EMF / truncated inputs before calling SetEnhMetaFileBits
  if (sample_size < 88) return;
  uint32_t emr_type = 0;
  memcpy(&emr_type, g_sample_buf, sizeof(emr_type));
  if (emr_type != 1u) return; // EMR_HEADER == 1

  HENHMETAFILE hemf = SetEnhMetaFileBits(sample_size, g_sample_buf);
  if (hemf) {
    if (!g_pex) reset_docex_doc();
    if (g_pex) {
      auto **vt = *reinterpret_cast<void ***>(g_pex);
      long hr = reinterpret_cast<FnHrAddPageFromEmf>(vt[6])(g_pex, hemf);
      ++g_pages_since_reuse;
      if (hr < 0) {
        ++g_consec_errors;
      } else {
        g_consec_errors = 0;
      }
      if (g_consec_errors >= 3 || g_pages_since_reuse >= DOCEX_REUSE_INTERVAL) {
        reset_docex_doc();
      }
    }
    DeleteEnhMetaFile(hemf);
  }

  cleanup_mso_tmp_files();
}

static std::string wide_to_utf8(const wchar_t *w) {
  if (!w || !*w) return {};
  int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  if (len <= 1) return {};
  std::string s(len - 1, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), len, nullptr, nullptr);
  return s;
}

static bool parse_fuzz_arg(std::string &out_arg, bool &out_is_shm) {
  int argc = 0;
  LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (!argv) return false;
  bool found = false;
  for (int i = 1; i < argc; ++i) {
    if (_wcsicmp(argv[i], L"/fmt:xps") == 0) {
      g_doc_fmt = 2;
      g_alternate_fmt = false;
    } else if (_wcsicmp(argv[i], L"/fmt:pdf") == 0) {
      g_doc_fmt = 1;
      g_alternate_fmt = false;
    } else if (_wcsicmp(argv[i], L"/fmt:both") == 0) {
      g_alternate_fmt = true;
    } else if (_wcsnicmp(argv[i], L"/tmpdir:", 8) == 0 && argv[i][8] != L'\0') {
      wcsncpy(g_custom_tmp_dir, argv[i] + 8, MAX_PATH - 2);
      g_custom_tmp_dir[MAX_PATH - 2] = L'\0';
      size_t n = wcslen(g_custom_tmp_dir);
      if (n > 0 && g_custom_tmp_dir[n - 1] != L'\\' && g_custom_tmp_dir[n - 1] != L'/') {
        g_custom_tmp_dir[n] = L'\\';
        g_custom_tmp_dir[n + 1] = L'\0';
      }
    } else if (wcsncmp(argv[i], L"/shm:", 5) == 0) {
      out_arg = wide_to_utf8(argv[i] + 5);
      out_is_shm = true;
      found = true;
    } else if (wcsncmp(argv[i], L"/file:", 6) == 0) {
      out_arg = wide_to_utf8(argv[i] + 6);
      out_is_shm = false;
      found = true;
    } else if ((wcscmp(argv[i], L"/fuzzshm") == 0 || wcscmp(argv[i], L"-m") == 0) && i + 1 < argc) {
      out_arg = wide_to_utf8(argv[++i]);
      out_is_shm = true;
      found = true;
    } else if ((wcscmp(argv[i], L"/fuzzfile") == 0 || wcscmp(argv[i], L"-f") == 0) && i + 1 < argc) {
      out_arg = wide_to_utf8(argv[++i]);
      out_is_shm = false;
      found = true;
    }
  }
  LocalFree(argv);
  return found;
}

static DWORD WINAPI HarnessThread(LPVOID) {
  // Wait for WINWORD.EXE to load MSO.DLL and finish MsoFInitOffice (DocEx formats enabled)
  HMODULE hmso = nullptr;
  for (int i = 0; i < 200 && !hmso; ++i) {
    hmso = GetModuleHandleW(L"MSO.DLL");
    if (!hmso) Sleep(25);
  }
  if (!hmso) TerminateProcess(GetCurrentProcess(), 1);

  auto get_fmts = reinterpret_cast<FnGetSupportedFmts>(
      GetProcAddress(hmso, reinterpret_cast<LPCSTR>(ORD_DOCEX_GET_SUPPORTED_FMTS)));
  unsigned long mask = 0;
  for (int i = 0; i < 200 && mask == 0; ++i) {
    if (get_fmts) get_fmts(&mask);
    if (mask == 0) Sleep(25);
  }
  if (mask == 0) TerminateProcess(GetCurrentProcess(), 2);

  // Wait briefly for WINWORD.EXE to finish remaining Mso20/AppHost initialization
  Sleep(1500);

  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  g_docex_create = reinterpret_cast<FnDocExCreate>(
      GetProcAddress(hmso, reinterpret_cast<LPCSTR>(ORD_DOCEX_CREATE)));
  g_docex_reuse = reinterpret_cast<FnDocExReuse>(
      GetProcAddress(hmso, reinterpret_cast<LPCSTR>(ORD_DOCEX_REUSE)));

  std::string fuzz_arg;
  if (!parse_fuzz_arg(fuzz_arg, g_use_shared_memory)) {
    TerminateProcess(GetCurrentProcess(), 4);
  }

  if (g_custom_tmp_dir[0]) {
    wcsncpy(g_tmp_dir, g_custom_tmp_dir, MAX_PATH - 1);
    g_tmp_dir[MAX_PATH - 1] = L'\0';
  } else {
    GetTempPathW(MAX_PATH, g_tmp_dir);
  }

  if (!reset_docex_doc()) {
    TerminateProcess(GetCurrentProcess(), 3);
  }

  install_mso_tmp_cleanup_hook();

  if (g_use_shared_memory) {
    if (!setup_shmem(fuzz_arg.c_str())) {
      TerminateProcess(GetCurrentProcess(), 5);
    }
  }

  // Enter fuzz target (TinyInst persists/loops here)
  fuzz(const_cast<char *>(fuzz_arg.c_str()));

  // Clean exit after -iterations finishes
  if (g_pex) {
    auto **vt = *reinterpret_cast<void ***>(g_pex);
    reinterpret_cast<FnHrFinalize>(vt[13])(g_pex);
    if (g_docex_reuse) g_docex_reuse(g_pex);
    static_cast<IUnknown *>(g_pex)->Release();
    g_pex = nullptr;
  }
  if (g_out_path[0]) DeleteFileW(g_out_path);
  cleanup_mso_tmp_files();
  TerminateProcess(GetCurrentProcess(), 0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(hinst);
    HANDLE ht = CreateThread(nullptr, 0, HarnessThread, nullptr, 0, nullptr);
    if (ht) CloseHandle(ht);
  }
  return TRUE;
}
