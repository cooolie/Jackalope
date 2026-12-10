#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// Shared memory configuration matching Jackalope's SampleDelivery (SHM)
static constexpr uint32_t MAX_SAMPLE_SIZE = 1000000;
static constexpr size_t SHM_SIZE = 4 + MAX_SAMPLE_SIZE;

static unsigned char *g_shm_data = nullptr;
static bool g_use_shared_memory = false;
static bool g_include_file_api = false;
static bool g_quiet = false;

// MSO.dll (16.0.20527.20194) exact ordinal exports resolved via MSO.pdb:
static constexpr uintptr_t ORD_CBOA_FROM_HENHMETAFILE = 55483; // int __cdecl CbOAFromHENHMETAFILE(HENHMETAFILE, u8*, int)
static constexpr uintptr_t ORD_CBOA_FROM_HMETAFILE    = 35748; // int __cdecl CbOAFromHMETAFILE(HMETAFILE, u8*, int)
static constexpr uintptr_t ORD_FSCAN_METAFILE_RECORD  = 55803; // int __cdecl FScanMetaFileRecord(HMETAFILE, METAFILEINFO*)
static constexpr uintptr_t ORD_MSO_FCREATE_EMF_BLIP   = 53218; // int __cdecl MsoFCreateEmfBlip(IMsoBlip**, HENHMETAFILE, MSOABORT*)
static constexpr uintptr_t ORD_MSO_PIB_FROM_WZ_OPTS   = 2532;  // IMsoBlip* __cdecl MsoPibFromWzOptions(wchar_t const*, u32, MSOABORT*, wchar_t const*, int)

using FnCbOAFromHemf        = int(__cdecl *)(HENHMETAFILE, uint8_t *, int);
using FnCbOAFromHmf         = int(__cdecl *)(HMETAFILE, uint8_t *, int);
using FnFScanMetaFileRecord = int(__cdecl *)(HMETAFILE, uint8_t *);
using FnMsoFCreateEmfBlip   = int(__cdecl *)(void **, HENHMETAFILE, void *);
using FnMsoPibFromWzOptions = void *(__cdecl *)(const wchar_t *, uint32_t, void *, const wchar_t *, int);

static HMODULE g_hmso = nullptr;
static FnCbOAFromHemf        g_cb_oa_hemf       = nullptr;
static FnCbOAFromHmf         g_cb_oa_hmf        = nullptr;
static FnFScanMetaFileRecord g_fscan_wmf        = nullptr;
static FnMsoFCreateEmfBlip   g_fcreate_emf_blip = nullptr;
static FnMsoPibFromWzOptions g_pib_from_wz      = nullptr;

static uint8_t g_oa_buf[65536];
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];

static const wchar_t *kDefaultMsoDir =
    L"E:\\office\\artifacts\\staging\\c2r-mec-202611-202612\\16.0.20527.20194\\pe4mec";

static std::wstring utf8_to_wide(const char *s) {
  if (!s || !*s) return {};
  int len = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
  if (len <= 0) {
    len = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(len - 1, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, w.data(), len);
    return w;
  }
  std::wstring w(len - 1, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s, -1, w.data(), len);
  return w;
}

template <typename T>
static T get_ordinal(HMODULE hmod, uintptr_t ord) {
  FARPROC p = GetProcAddress(hmod, reinterpret_cast<LPCSTR>(ord));
  return reinterpret_cast<T>(p);
}

static bool init_mso(const std::wstring &mso_dir) {
  std::wstring mso_dll = (fs::path(mso_dir) / L"MSO.dll").wstring();

  if (!g_quiet) {
    wprintf(L"[*] MSO dir : %ls\n", mso_dir.c_str());
    wprintf(L"[*] MSO.dll : %ls\n", mso_dll.c_str());
  }

  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  SetDllDirectoryW(mso_dir.c_str());

  g_hmso = LoadLibraryExW(mso_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!g_hmso) {
    fprintf(stderr, "[!] LoadLibraryExW(MSO.dll) failed, GetLastError=%lu\n", GetLastError());
    return false;
  }
  if (!g_quiet) {
    printf("[+] Loaded MSO.dll @ %p\n", static_cast<void *>(g_hmso));
  }

  g_cb_oa_hemf       = get_ordinal<FnCbOAFromHemf>(g_hmso, ORD_CBOA_FROM_HENHMETAFILE);
  g_cb_oa_hmf        = get_ordinal<FnCbOAFromHmf>(g_hmso, ORD_CBOA_FROM_HMETAFILE);
  g_fscan_wmf        = get_ordinal<FnFScanMetaFileRecord>(g_hmso, ORD_FSCAN_METAFILE_RECORD);
  g_fcreate_emf_blip = get_ordinal<FnMsoFCreateEmfBlip>(g_hmso, ORD_MSO_FCREATE_EMF_BLIP);
  g_pib_from_wz      = get_ordinal<FnMsoPibFromWzOptions>(g_hmso, ORD_MSO_PIB_FROM_WZ_OPTS);

  if (!g_cb_oa_hemf || !g_cb_oa_hmf || !g_fscan_wmf || !g_fcreate_emf_blip || !g_pib_from_wz) {
    fprintf(stderr, "[!] Failed to resolve one or more MSO.dll metafile ordinal exports\n");
    return false;
  }

  if (!g_quiet) {
    printf("[+] Resolved all 5 metafile ordinal exports from MSO.dll\n");
  }
  return true;
}

static HENHMETAFILE create_sample_emf(const std::wstring &out_path) {
  RECT rc = {0, 0, 4000, 3000};
  HDC hdc = CreateEnhMetaFileW(nullptr, out_path.empty() ? nullptr : out_path.c_str(), &rc, nullptr);
  if (!hdc) {
    fprintf(stderr, "[!] CreateEnhMetaFileW failed, GetLastError=%lu\n", GetLastError());
    std::exit(1);
  }
  Rectangle(hdc, 10, 10, 200, 150);
  Ellipse(hdc, 40, 40, 180, 120);
  MoveToEx(hdc, 10, 10, nullptr);
  LineTo(hdc, 200, 150);
  HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
  if (!hemf) {
    fprintf(stderr, "[!] CloseEnhMetaFile failed, GetLastError=%lu\n", GetLastError());
    std::exit(1);
  }
  return hemf;
}

static HMETAFILE create_sample_wmf() {
  HDC hdc = CreateMetaFileW(nullptr);
  if (!hdc) {
    fprintf(stderr, "[!] CreateMetaFileW failed, GetLastError=%lu\n", GetLastError());
    std::exit(1);
  }
  Rectangle(hdc, 0, 0, 100, 80);
  MoveToEx(hdc, 0, 0, nullptr);
  LineTo(hdc, 100, 80);
  HMETAFILE hmf = CloseMetaFile(hdc);
  if (!hmf) {
    fprintf(stderr, "[!] CloseMetaFile failed, GetLastError=%lu\n", GetLastError());
    std::exit(1);
  }
  return hmf;
}

static int setup_shmem(const char *name) {
  HANDLE map_file = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
  if (map_file == nullptr) {
    fprintf(stderr, "[!] OpenFileMappingA(%s) failed, err=%lu\n", name, GetLastError());
    return 0;
  }

  g_shm_data = static_cast<unsigned char *>(
      MapViewOfFile(map_file, FILE_MAP_ALL_ACCESS, 0, 0, SHM_SIZE));
  if (g_shm_data == nullptr) {
    fprintf(stderr, "[!] MapViewOfFile failed, err=%lu\n", GetLastError());
    CloseHandle(map_file);
    return 0;
  }
  return 1;
}

// Exported Jackalope fuzz target function.
// Accepts either a file path (-f) or shared memory name (-m).
extern "C" __declspec(dllexport) void fuzz(char *name) {
  uint32_t sample_size = 0;

  if (g_use_shared_memory) {
    if (!g_shm_data) return;
    sample_size = *reinterpret_cast<uint32_t *>(g_shm_data);
    if (sample_size > MAX_SAMPLE_SIZE) sample_size = MAX_SAMPLE_SIZE;
    if (sample_size == 0) return;
    memcpy(g_sample_buf, g_shm_data + sizeof(uint32_t), sample_size);
  } else {
    FILE *fp = fopen(name, "rb");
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
  }

  // Try parsing input as EMF in memory
  HENHMETAFILE hemf = SetEnhMetaFileBits(sample_size, g_sample_buf);
  if (hemf) {
    void *pib = nullptr;
    g_fcreate_emf_blip(&pib, hemf, nullptr);
    g_cb_oa_hemf(hemf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
    DeleteEnhMetaFile(hemf);
  }

  // Try parsing input as WMF in memory
  HMETAFILE hmf = SetMetaFileBitsEx(sample_size, g_sample_buf);
  if (hmf) {
    uint8_t mfi[256] = {};
    g_fscan_wmf(hmf, mfi);
    g_cb_oa_hmf(hmf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
    DeleteMetaFile(hmf);
  }

  // Optionally also exercise file-path API in -f mode
  if (!g_use_shared_memory && g_include_file_api && name && *name) {
    std::wstring wpath = utf8_to_wide(name);
    g_pib_from_wz(wpath.c_str(), 0, nullptr, nullptr, 0);
  }
}

static int run_standalone(const std::wstring &custom_emf, int bench_iters) {
  std::wstring emf_path;
  HENHMETAFILE hemf = nullptr;

  if (!custom_emf.empty()) {
    emf_path = custom_emf;
    if (!g_quiet) wprintf(L"[*] Loading custom EMF: %ls\n", emf_path.c_str());
    hemf = GetEnhMetaFileW(emf_path.c_str());
    if (!hemf) {
      fwprintf(stderr, L"[!] GetEnhMetaFileW failed for %ls, err=%lu\n", emf_path.c_str(), GetLastError());
      return 1;
    }
  } else {
    emf_path = (fs::current_path() / L"test_sample.emf").wstring();
    if (!g_quiet) wprintf(L"[*] Generating synthetic EMF: %ls\n", emf_path.c_str());
    hemf = create_sample_emf(emf_path);
  }

  if (bench_iters > 0) {
    // Extract raw EMF/WMF bytes for in-memory benchmark matching fuzz()
    UINT emf_len = GetEnhMetaFileBits(hemf, 0, nullptr);
    std::vector<uint8_t> emf_bytes(emf_len);
    GetEnhMetaFileBits(hemf, emf_len, emf_bytes.data());

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    int ok_count = 0;
    for (int i = 0; i < bench_iters; ++i) {
      HENHMETAFILE h = SetEnhMetaFileBits(emf_len, emf_bytes.data());
      if (h) {
        void *pib = nullptr;
        int ok = g_fcreate_emf_blip(&pib, h, nullptr);
        if (ok && pib) ++ok_count;
        g_cb_oa_hemf(h, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
        DeleteEnhMetaFile(h);
      }
    }

    QueryPerformanceCounter(&t1);
    double elapsed = static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
    printf("[Bench] %d iters in %.4f s (%.1f exec/s), blip_ok=%d\n",
           bench_iters, elapsed, bench_iters / elapsed, ok_count);

    DeleteEnhMetaFile(hemf);
    return 0;
  }

  printf("[+] HENHMETAFILE = %p\n", static_cast<void *>(hemf));

  // Test 1: MsoFCreateEmfBlip
  void *pib = nullptr;
  int blip_ok = g_fcreate_emf_blip(&pib, hemf, nullptr);
  printf("[Test 1] MsoFCreateEmfBlip(hemf)      -> ok=%d, IMsoBlip*=%p\n", blip_ok, pib);

  // Test 2: MsoPibFromWzOptions
  void *pib_file = g_pib_from_wz(emf_path.c_str(), 0, nullptr, nullptr, 0);
  printf("[Test 2] MsoPibFromWzOptions(.emf)    -> IMsoBlip*=%p\n", pib_file);

  // Test 3: FScanMetaFileRecord on synthetic WMF
  HMETAFILE hmf = create_sample_wmf();
  printf("[+] HMETAFILE    = %p\n", static_cast<void *>(hmf));
  uint8_t mfi[256] = {};
  int scan_ok = g_fscan_wmf(hmf, mfi);
  uint32_t rec_count = 0;
  memcpy(&rec_count, mfi, sizeof(rec_count));
  printf("[Test 3] FScanMetaFileRecord(hmf)     -> ok=%d, records=%u\n", scan_ok, rec_count);

  // Test 4: CbOAFromHENHMETAFILE / CbOAFromHMETAFILE
  int cb_emf = g_cb_oa_hemf(hemf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
  int cb_wmf = g_cb_oa_hmf(hmf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
  printf("[Test 4] CbOAFromHENHMETAFILE -> %d bytes | CbOAFromHMETAFILE -> %d bytes\n", cb_emf, cb_wmf);

  DeleteMetaFile(hmf);
  DeleteEnhMetaFile(hemf);
  printf("[+] Done!\n");
  return 0;
}

static void print_usage(const char *prog) {
  printf("Usage:\n");
  printf("  Fuzz mode:       %s [--mso-dir <dir>] [--include-file-api] [-q] <-f|-m> <file|shmem>\n", prog);
  printf("  Standalone mode: %s [--bench <N>] [mso_dir] [custom_emf]\n", prog);
}

int main(int argc, char **argv) {
  std::wstring mso_dir = kDefaultMsoDir;
  std::wstring custom_emf;
  bool fuzz_mode = false;
  char *fuzz_arg = nullptr;
  int bench_iters = 0;

  std::vector<const char *> positional;

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      print_usage(argv[0]);
      return 0;
    } else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) {
      g_quiet = true;
    } else if (strcmp(argv[i], "--include-file-api") == 0) {
      g_include_file_api = true;
    } else if (strcmp(argv[i], "--mso-dir") == 0 && i + 1 < argc) {
      mso_dir = utf8_to_wide(argv[++i]);
    } else if (strcmp(argv[i], "--bench") == 0 && i + 1 < argc) {
      bench_iters = atoi(argv[++i]);
    } else if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
      fuzz_mode = true;
      g_use_shared_memory = true;
      fuzz_arg = argv[++i];
    } else if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) {
      fuzz_mode = true;
      g_use_shared_memory = false;
      fuzz_arg = argv[++i];
    } else {
      positional.push_back(argv[i]);
    }
  }

  if (!fuzz_mode) {
    if (positional.size() >= 1) mso_dir = utf8_to_wide(positional[0]);
    if (positional.size() >= 2) custom_emf = utf8_to_wide(positional[1]);
  }

  if (!init_mso(mso_dir)) {
    return 1;
  }

  int rc = 0;
  if (fuzz_mode) {
    if (g_use_shared_memory) {
      if (!setup_shmem(fuzz_arg)) {
        CoUninitialize();
        return 1;
      }
    }
    fuzz(fuzz_arg);
  } else {
    rc = run_standalone(custom_emf, bench_iters);
  }

  CoUninitialize();
  return rc;
}
