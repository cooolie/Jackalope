#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <gdiplus.h>
#include <psapi.h>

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
static bool g_enable_docex = false;
static bool g_full_mode = false;
static bool g_skip_known_dib_oob = false;
static bool g_quiet = false;

// RAII guard so IMsoBlip / IStream objects do not leak when MSO.DLL throws C++ exceptions (e.g. SafeIntException).
struct ComGuard {
  IUnknown *ptr = nullptr;
  ComGuard() = default;
  explicit ComGuard(void *p) : ptr(static_cast<IUnknown *>(p)) {}
  ~ComGuard() {
    if (ptr) ptr->Release();
  }
  void reset(void *p = nullptr) {
    if (ptr) ptr->Release();
    ptr = static_cast<IUnknown *>(p);
  }
  ComGuard(const ComGuard &) = delete;
  ComGuard &operator=(const ComGuard &) = delete;
};

// Track and immediately delete temporary files MSO.dll creates in INetCache\Content.MSO\
// so long fuzzing runs do not leak millions of files and degrade NTFS performance.
using FnCreateFileW = HANDLE(WINAPI *)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static FnCreateFileW g_orig_CreateFileW = nullptr;
static constexpr int MAX_TRACKED_MSO_TMP = 32;
static wchar_t g_mso_tmp_files[MAX_TRACKED_MSO_TMP][MAX_PATH];
static int g_mso_tmp_count = 0;

static HANDLE WINAPI HookCreateFileW(LPCWSTR fn, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa,
                                     DWORD disp, DWORD fl, HANDLE tmpl) {
  const bool is_mso_cache = (fn && wcsstr(fn, L"Content.MSO\\") != nullptr);
  if (is_mso_cache) {
    sh |= FILE_SHARE_DELETE;
  }
  HANDLE r = g_orig_CreateFileW(fn, acc, sh, sa, disp, fl, tmpl);
  if (r != INVALID_HANDLE_VALUE && is_mso_cache) {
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
  }
  return r;
}

static void cleanup_mso_tmp_files() {
  for (int i = 0; i < g_mso_tmp_count; ++i) {
    DeleteFileW(g_mso_tmp_files[i]);
  }
  g_mso_tmp_count = 0;
}

static void install_mso_tmp_cleanup_hook() {
  HMODULE mods[512];
  DWORD cb = 0;
  if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cb)) return;
  HMODULE self = GetModuleHandleW(nullptr);
  for (DWORD i = 0; i < cb / sizeof(HMODULE); ++i) {
    if (mods[i] == self) continue;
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

static inline uint32_t sample_hash32(const uint8_t *data, uint32_t size) {
  uint32_t h = 2166136261u;
  uint32_t step = (size > 256u) ? (size / 64u) : 1u;
  for (uint32_t i = 0; i < size; i += step) {
    h ^= data[i];
    h *= 16777619u;
  }
  h ^= size;
  h *= 16777619u;
  return h;
}

// MSO.dll (16.0.20527.20194) exact ordinal exports resolved via MSO.pdb:
static constexpr uintptr_t ORD_CBOA_FROM_HENHMETAFILE = 55483; // int __cdecl CbOAFromHENHMETAFILE(HENHMETAFILE, u8*, int)
static constexpr uintptr_t ORD_CBOA_FROM_HMETAFILE    = 35748; // int __cdecl CbOAFromHMETAFILE(HMETAFILE, u8*, int)
static constexpr uintptr_t ORD_FSCAN_METAFILE_RECORD  = 55803; // int __cdecl FScanMetaFileRecord(HMETAFILE, METAFILEINFO*)
static constexpr uintptr_t ORD_MSO_FCREATE_EMF_BLIP   = 53218; // int __cdecl MsoFCreateEmfBlip(IMsoBlip**, HENHMETAFILE, MSOABORT*)
static constexpr uintptr_t ORD_MSO_PIB_FROM_WZ_OPTS   = 2532;  // IMsoBlip* __cdecl MsoPibFromWzOptions(wchar_t const*, u32, MSOABORT*, wchar_t const*, int)
static constexpr uintptr_t ORD_MSO_FLOAD_BLIP         = 50755; // int __cdecl MsoFLoadBlip(MSOBLIPTYPE, IMsoBlip**, IStream*, MSOABORT*)
static constexpr uintptr_t ORD_HR_CREATE_BLIP_EMF     = 55118; // long __cdecl HrCreateBlipFromEnhMetafile(HENHMETAFILE, ulong, IMsoBlip**, MSOABORT*)
static constexpr uintptr_t ORD_TRY_CONVERT_BLIP_EMF   = 47812; // void __cdecl TryConvertBlipToEnhMetafile(ulong, IMsoBlip**, MSOABORT*)
static constexpr uintptr_t ORD_MSO_FSET_EXTENT_SIZES  = 59673; // bool __cdecl MsoFSetExtentAndSizes(bool, HENHMETAFILE, RECT*, POINT*, ulong*)
static constexpr uintptr_t ORD_FGET_WMF_BOUNDS        = 61388; // bool __cdecl FGetWmfBounds(HMETAFILE, RECT*)
static constexpr uintptr_t ORD_METAFILEBLIP_GETBOUNDS = 60253; // void __cdecl MetafileBlip::GetBounds(RECT*) const
static constexpr uintptr_t ORD_GPI_INIT_HEMF          = 12955; // bool __cdecl GPIMAGEHOLDER::FInitHEMF(HENHMETAFILE)
static constexpr uintptr_t ORD_GPI_INIT_HWMF          = 55492; // bool __cdecl GPIMAGEHOLDER::FInitHWMF(HMETAFILE, RECT const*, POINT const*)
static constexpr uintptr_t ORD_GPI_INIT_ISTREAM       = 38069; // bool __cdecl GPIMAGEHOLDER::FInitIStream(IStream*)
static constexpr uintptr_t ORD_GPI_CLEAN              = 63162; // void __cdecl GPIMAGEHOLDER::Clean()
static constexpr uintptr_t ORD_DOCEX_CREATE           = 33276; // long __cdecl MsoHrCreateDocExporter(ulong, IMsoDocExporter**, IMsoDocExporterSite*, wchar_t const*)
static constexpr uintptr_t ORD_DOCEX_CREATEDOC_DRM    = 41672; // long __cdecl MsoHrDocexCreateDocDRM(IUnknown*, wchar_t const*, IMsoDrmDocument*, ulong)
static constexpr uintptr_t ORD_DOCEX_ADD_PAGE_EMF     = 43860; // long __cdecl MsoHrAddPageFromEmf(IUnknown*, HENHMETAFILE, float, float, uint*)
static constexpr uintptr_t ORD_DOCEX_REUSE            = 7423;  // long __cdecl MsoHrPrepareDocExporterForReuse(IUnknown*)
static constexpr uintptr_t ORD_HR_LOAD_BLIP_BASE64    = 48991; // long __cdecl HrLoadBlipFromBase64Wz(wchar_t const*, ulong, IMsoBlip**, MSOABORT*)
static constexpr uintptr_t ORD_FCREATE_PNG_FROM_DIB   = 12967; // int __cdecl MsoFCreatePngBlipFromDib(IMsoBlip**, void const*, BITMAPINFO const*, MSOABORT*, int)

using FnCbOAFromHemf        = int(__cdecl *)(HENHMETAFILE, uint8_t *, int);
using FnCbOAFromHmf         = int(__cdecl *)(HMETAFILE, uint8_t *, int);
using FnFScanMetaFileRecord = int(__cdecl *)(HMETAFILE, uint8_t *);
using FnMsoFCreateEmfBlip   = int(__cdecl *)(void **, HENHMETAFILE, void *);
using FnMsoPibFromWzOptions = void *(__cdecl *)(const wchar_t *, uint32_t, void *, const wchar_t *, int);
using FnMsoFLoadBlip        = int(__cdecl *)(int, void **, IStream *, void *);
using FnHrCreateBlipEmf     = long(__cdecl *)(HENHMETAFILE, unsigned long, void **, void *);
using FnTryConvertBlipEmf   = void(__cdecl *)(unsigned long, void **, void *);
using FnMsoFSetExtentSizes  = bool(__cdecl *)(bool, HENHMETAFILE, RECT *, POINT *, unsigned long *);
using FnFGetWmfBounds       = bool(__cdecl *)(HMETAFILE, RECT *);
using FnMetafileGetBounds   = void(__cdecl *)(void *, RECT *);
using FnGpiInitHemf         = bool(__cdecl *)(void *, HENHMETAFILE);
using FnGpiInitHwmf         = bool(__cdecl *)(void *, HMETAFILE, const RECT *, const POINT *);
using FnGpiInitIStream      = bool(__cdecl *)(void *, IStream *);
using FnGpiClean            = void(__cdecl *)(void *);
using FnDocExCreate         = long(__cdecl *)(unsigned long, void **, void *, const wchar_t *);
using FnDocExCreateDocDrm   = long(__cdecl *)(void *, const wchar_t *, void *, unsigned long);
using FnDocExAddPageEmf     = long(__cdecl *)(void *, HENHMETAFILE, float, float, unsigned int *);
using FnDocExReuse          = long(__cdecl *)(void *);
using FnHrLoadBlipBase64    = long(__cdecl *)(const wchar_t *, unsigned long, void **, void *);
using FnFCreatePngFromDib   = int(__cdecl *)(void **, const void *, const BITMAPINFO *, void *, int);

static HMODULE g_hmso = nullptr;
static FnCbOAFromHemf        g_cb_oa_hemf       = nullptr;
static FnCbOAFromHmf         g_cb_oa_hmf        = nullptr;
static FnFScanMetaFileRecord g_fscan_wmf        = nullptr;
static FnMsoFCreateEmfBlip   g_fcreate_emf_blip = nullptr;
static FnMsoPibFromWzOptions g_pib_from_wz      = nullptr;
static FnMsoFLoadBlip        g_fload_blip       = nullptr;
static FnHrCreateBlipEmf     g_hr_create_blip   = nullptr;
static FnTryConvertBlipEmf   g_try_conv_blip    = nullptr;
static FnMsoFSetExtentSizes  g_fset_extent      = nullptr;
static FnFGetWmfBounds       g_fget_wmf_bounds  = nullptr;
static FnMetafileGetBounds   g_mf_get_bounds    = nullptr;
static FnGpiInitHemf         g_gpi_init_hemf    = nullptr;
static FnGpiInitHwmf         g_gpi_init_hwmf    = nullptr;
static FnGpiInitIStream      g_gpi_init_istream = nullptr;
static FnGpiClean            g_gpi_clean        = nullptr;
static FnDocExCreate         g_docex_create     = nullptr;
static FnDocExCreateDocDrm   g_docex_createdoc  = nullptr;
static FnDocExAddPageEmf     g_docex_add_emf    = nullptr;
static FnDocExReuse          g_docex_reuse      = nullptr;
static FnHrLoadBlipBase64    g_hr_load_base64   = nullptr;
static FnFCreatePngFromDib   g_fcreate_png_dib  = nullptr;

static uint8_t g_oa_buf[65536];
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];
static uint8_t g_stream_buf[128 + MAX_SAMPLE_SIZE + 65536];
static uint8_t g_dib_bits[64 * 64 * 4];
static uint8_t g_dib8_bits[64 * 64];
static wchar_t g_b64_buf[48 * 1024];
static ULONG_PTR g_gdiplus_token = 0;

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
  Gdiplus::GdiplusStartupInput gdip_input;
  Gdiplus::GdiplusStartup(&g_gdiplus_token, &gdip_input, nullptr);
  SetDllDirectoryW(mso_dir.c_str());

  g_hmso = LoadLibraryExW(mso_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!g_hmso) {
    fprintf(stderr, "[!] LoadLibraryExW(MSO.dll) failed, GetLastError=%lu\n", GetLastError());
    return false;
  }
  if (!g_quiet) {
    printf("[+] Loaded MSO.dll @ %p\n", static_cast<void *>(g_hmso));
  }
  install_mso_tmp_cleanup_hook();

  g_cb_oa_hemf       = get_ordinal<FnCbOAFromHemf>(g_hmso, ORD_CBOA_FROM_HENHMETAFILE);
  g_cb_oa_hmf        = get_ordinal<FnCbOAFromHmf>(g_hmso, ORD_CBOA_FROM_HMETAFILE);
  g_fscan_wmf        = get_ordinal<FnFScanMetaFileRecord>(g_hmso, ORD_FSCAN_METAFILE_RECORD);
  g_fcreate_emf_blip = get_ordinal<FnMsoFCreateEmfBlip>(g_hmso, ORD_MSO_FCREATE_EMF_BLIP);
  g_pib_from_wz      = get_ordinal<FnMsoPibFromWzOptions>(g_hmso, ORD_MSO_PIB_FROM_WZ_OPTS);
  g_fload_blip       = get_ordinal<FnMsoFLoadBlip>(g_hmso, ORD_MSO_FLOAD_BLIP);
  g_hr_create_blip   = get_ordinal<FnHrCreateBlipEmf>(g_hmso, ORD_HR_CREATE_BLIP_EMF);
  g_try_conv_blip    = get_ordinal<FnTryConvertBlipEmf>(g_hmso, ORD_TRY_CONVERT_BLIP_EMF);
  g_fset_extent      = get_ordinal<FnMsoFSetExtentSizes>(g_hmso, ORD_MSO_FSET_EXTENT_SIZES);
  g_fget_wmf_bounds  = get_ordinal<FnFGetWmfBounds>(g_hmso, ORD_FGET_WMF_BOUNDS);
  g_mf_get_bounds    = get_ordinal<FnMetafileGetBounds>(g_hmso, ORD_METAFILEBLIP_GETBOUNDS);
  g_gpi_init_hemf    = get_ordinal<FnGpiInitHemf>(g_hmso, ORD_GPI_INIT_HEMF);
  g_gpi_init_hwmf    = get_ordinal<FnGpiInitHwmf>(g_hmso, ORD_GPI_INIT_HWMF);
  g_gpi_init_istream = get_ordinal<FnGpiInitIStream>(g_hmso, ORD_GPI_INIT_ISTREAM);
  g_gpi_clean        = get_ordinal<FnGpiClean>(g_hmso, ORD_GPI_CLEAN);
  g_docex_create     = get_ordinal<FnDocExCreate>(g_hmso, ORD_DOCEX_CREATE);
  g_docex_createdoc  = get_ordinal<FnDocExCreateDocDrm>(g_hmso, ORD_DOCEX_CREATEDOC_DRM);
  g_docex_add_emf    = get_ordinal<FnDocExAddPageEmf>(g_hmso, ORD_DOCEX_ADD_PAGE_EMF);
  g_docex_reuse      = get_ordinal<FnDocExReuse>(g_hmso, ORD_DOCEX_REUSE);
  g_hr_load_base64   = get_ordinal<FnHrLoadBlipBase64>(g_hmso, ORD_HR_LOAD_BLIP_BASE64);
  g_fcreate_png_dib  = get_ordinal<FnFCreatePngFromDib>(g_hmso, ORD_FCREATE_PNG_FROM_DIB);

  if (!g_cb_oa_hemf || !g_cb_oa_hmf || !g_fscan_wmf || !g_fcreate_emf_blip || !g_pib_from_wz || !g_fload_blip) {
    fprintf(stderr, "[!] Failed to resolve one or more MSO.dll metafile ordinal exports\n");
    return false;
  }

  if (!g_quiet) {
    printf("[+] Resolved MSO.dll metafile/blip/docex ordinal exports\n");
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

// Minimal C++ COM stub for IMsoDocExporterSite (used by MsoHrCreateDocExporter)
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

// Build a valid RFC 1950 zlib stream using uncompressed stored deflate blocks (zero external deps).
// Forces MSO.dll through its real zlib inflate + MetafileBlip::FLoadMHeader/FLoadPrimary path.
static uint32_t encode_zlib_stored(const uint8_t *src, uint32_t len, uint8_t *dst) {
  uint8_t *p = dst;
  *p++ = 0x78; // CMF: deflate, 32K window
  *p++ = 0x01; // FLG: no dict, check bits

  uint32_t s1 = 1, s2 = 0;
  uint32_t pos = 0;
  while (pos < len || (len == 0 && pos == 0)) {
    uint32_t chunk = (len - pos > 65535u) ? 65535u : (len - pos);
    bool is_last = (pos + chunk >= len);
    *p++ = is_last ? 0x01 : 0x00;
    uint16_t clen = static_cast<uint16_t>(chunk);
    uint16_t nlen = static_cast<uint16_t>(~clen);
    memcpy(p, &clen, 2); p += 2;
    memcpy(p, &nlen, 2); p += 2;
    if (chunk > 0) {
      memcpy(p, src + pos, chunk);
      p += chunk;
      for (uint32_t i = 0; i < chunk; ++i) {
        s1 = (s1 + src[pos + i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
      }
      pos += chunk;
    }
    if (is_last) break;
  }
  uint32_t adler = (s2 << 16) | s1;
  *p++ = static_cast<uint8_t>((adler >> 24) & 0xFF);
  *p++ = static_cast<uint8_t>((adler >> 16) & 0xFF);
  *p++ = static_cast<uint8_t>((adler >> 8) & 0xFF);
  *p++ = static_cast<uint8_t>(adler & 0xFF);
  return static_cast<uint32_t>(p - dst);
}

// Exercise IMsoBlip virtual methods (rendering, export, conversion, save, rotation, optimize, metadata)
// using exact vtable slots verified against MSO.pdb (16.0.20527.20194).
// Heavy GDI/DIB rendering & rotation paths are deterministically routed by sample hash `h`
// (or all executed when --full is enabled) so crash reproduction stays 100% deterministic.
static void exercise_mso_blip(void *pib, int bt, uint32_t h) {
  if (!pib) return;
  auto **vt = *reinterpret_cast<void ***>(pib);

  // [13] CwchDescription, [18] Size, [26] GetExtent, [28] GetDimensions, [32] Fbh, [33] CbOA, [38] GetPaletteEntriesGamma, Ord 60253 GetBounds
  using FnCwchDesc = int(__cdecl *)(void *, wchar_t *, int);
  using FnSize     = unsigned long(__cdecl *)(void *, int);
  using FnGetPt    = void(__cdecl *)(void *, POINT *);
  using FnFbh      = void(__cdecl *)(void *, void *, int);
  using FnCbOA     = unsigned long(__cdecl *)(void *, uint8_t *, unsigned long, const uint8_t **);
  using FnPalGamma = unsigned long(__cdecl *)(void *, PALETTEENTRY *, int, bool);

  wchar_t desc[64] = {};
  reinterpret_cast<FnCwchDesc>(vt[13])(pib, desc, 64);
  reinterpret_cast<FnSize>(vt[18])(pib, bt);
  POINT pt = {};
  reinterpret_cast<FnGetPt>(vt[26])(pib, &pt);
  reinterpret_cast<FnGetPt>(vt[28])(pib, &pt);
  if (g_mf_get_bounds && (bt == 2 || bt == 3)) {
    RECT rc_b = {};
    g_mf_get_bounds(pib, &rc_b);
  }
  uint8_t fbh_buf[8] = {};
  reinterpret_cast<FnFbh>(vt[32])(pib, fbh_buf, bt);
  const uint8_t *oa_ptr = nullptr;
  reinterpret_cast<FnCbOA>(vt[33])(pib, g_oa_buf, static_cast<unsigned long>(sizeof(g_oa_buf)), &oa_ptr);
  PALETTEENTRY pal[16] = {};
  reinterpret_cast<FnPalGamma>(vt[38])(pib, pal, 16, false);

  // Route the 4 expensive GDI/DIB render & rotation operations (~700-1700 us each) by sample hash.
  const uint32_t heavy_slot = (h >> 4) & 15u;
  using FnDrawToDib = int(__cdecl *)(void *, BITMAPINFO *, void *, const void *, int, void *);
  if (g_full_mode || heavy_slot == 0u || heavy_slot == 1u) {
    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 64;
    bmi.bmiHeader.biHeight = 64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    bmi.bmiHeader.biSizeImage = sizeof(g_dib_bits);
    uint8_t bdp[256] = {};
    if (g_full_mode || heavy_slot == 0u) {
      if (reinterpret_cast<FnDrawToDib>(vt[31])(pib, &bmi, g_dib_bits, bdp, 0, nullptr) && g_fcreate_png_dib) {
        void *pib_png = nullptr;
        if (g_fcreate_png_dib(&pib_png, g_dib_bits, &bmi, nullptr, 0) && pib_png) {
          static_cast<IUnknown *>(pib_png)->Release();
        }
      }
    }
    if (g_full_mode || heavy_slot == 1u) {
      bdp[0x2C] = 0x20; // alternate playback flag branch in EmfBlip::FDraw
      reinterpret_cast<FnDrawToDib>(vt[31])(pib, &bmi, g_dib_bits, bdp, 0, nullptr);
    }
  }

  // 8bpp indexed FDrawToDib -> exercises palette generation & quantization branch in ProtoBlip::FDrawToDib
  if (g_full_mode || heavy_slot == 2u) {
    struct {
      BITMAPINFOHEADER hdr;
      RGBQUAD colors[256];
    } bmi8 = {};
    bmi8.hdr.biSize = sizeof(BITMAPINFOHEADER);
    bmi8.hdr.biWidth = 64;
    bmi8.hdr.biHeight = 64;
    bmi8.hdr.biPlanes = 1;
    bmi8.hdr.biBitCount = 8;
    bmi8.hdr.biCompression = BI_RGB;
    bmi8.hdr.biSizeImage = sizeof(g_dib8_bits);
    bmi8.hdr.biClrUsed = 256;
    for (int i = 0; i < 256; ++i) {
      bmi8.colors[i].rgbBlue = static_cast<BYTE>(i);
      bmi8.colors[i].rgbGreen = static_cast<BYTE>(i);
      bmi8.colors[i].rgbRed = static_cast<BYTE>(i);
    }
    uint8_t bdp8[256] = {};
    reinterpret_cast<FnDrawToDib>(vt[31])(pib, reinterpret_cast<BITMAPINFO *>(&bmi8), g_dib8_bits, bdp8, 0, nullptr);
  }

  // [17] FExport(IStream*, bt, flags, abort) to EMF (2), WMF (3), JPEG (5), PNG (6), GIF (10) + [19] FSave(&fbh)
  using FnExport = int(__cdecl *)(void *, IStream *, int, uint64_t, void *);
  using FnSave   = int(__cdecl *)(void *, IStream *, int, const void *);
  IStream *out_stm = SHCreateMemStream(nullptr, 0);
  if (out_stm) {
    ComGuard out_stm_guard(out_stm);
    LARGE_INTEGER zero = {};
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 2, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 3, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 6, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    if (bt == 7 || g_full_mode || ((h >> 12) & 3u) == 0u) {
      reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 10, 0, nullptr); // GIF -> CBitmapSurface::FWriteGif -> GIFBMC::FFlush
      out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
      reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 5, 0, nullptr);  // JPEG -> JFIFBMC
      out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    }
    reinterpret_cast<FnSave>(vt[19])(pib, out_stm, bt, fbh_buf);
  }

  // [22] FCloneWithRotation(&pib_rot, axis, angle)
  if (g_full_mode || heavy_slot == 3u || bt == 7) {
    using FnCloneRot = int(__cdecl *)(void *, void **, int, int);
    static const int kAngles[3] = {90, 180, 270};
    int axis = static_cast<int>((h >> 16) & 1u);
    int angle = kAngles[(h >> 17) % 3u];
    void *pib_rot = nullptr;
    if (reinterpret_cast<FnCloneRot>(vt[22])(pib, &pib_rot, axis, angle) && pib_rot) {
      static_cast<IUnknown *>(pib_rot)->Release();
    }
  }

  // [35] PibOptimize()
  using FnOpt = void *(__cdecl *)(void *);
  void *pib_opt = reinterpret_cast<FnOpt>(vt[35])(pib);
  if (pib_opt && pib_opt != pib) {
    static_cast<IUnknown *>(pib_opt)->Release();
  }

  // [36] FGetIStream(bt, IStream**)
  using FnGetStm = int(__cdecl *)(void *, int, IStream **);
  IStream *blip_stm = nullptr;
  if (reinterpret_cast<FnGetStm>(vt[36])(pib, bt, &blip_stm) && blip_stm) {
    blip_stm->Release();
  }

  // [24] Hmf() & [25] Hemf() metafile conversion/decode
  using FnHmf  = HMETAFILE(__cdecl *)(void *, const wchar_t *, unsigned long, void *);
  using FnHemf = HENHMETAFILE(__cdecl *)(void *, HDC, const wchar_t *, void *);
  HMETAFILE hmf_out = reinterpret_cast<FnHmf>(vt[24])(pib, nullptr, 0, nullptr);
  if (hmf_out) DeleteMetaFile(hmf_out);
  HENHMETAFILE hemf_out = reinterpret_cast<FnHemf>(vt[25])(pib, nullptr, nullptr, nullptr);
  if (hemf_out) DeleteEnhMetaFile(hemf_out);
}

// Wrap raw EMF/WMF bytes into an MS-ODRAW OfficeArtBlip stream
// (uncompressed compression=0xFE and/or RFC 1950 zlib-compressed compression=0x00)
// and load via MsoFLoadBlip.
static void fuzz_via_istream(const uint8_t *data, uint32_t size, int bt, uint32_t h,
                             bool run_uncompressed, bool run_zlib, bool run_exercise) {
  if (!data || size == 0 || size > MAX_SAMPLE_SIZE) return;
  const uint16_t ver_inst = (bt == 2) ? static_cast<uint16_t>(0x3D4u << 4) : static_cast<uint16_t>(0x216u << 4);
  const uint16_t rec_type = (bt == 2) ? 0xF01Au : 0xF01Bu;
  int32_t rc[4] = {0, 0, 100, 100};
  int32_t pt[2] = {1000000, 1000000};

  // Path A: uncompressed (compression=0xFE) + optional IMsoBlip rendering/export pipeline
  if (run_uncompressed) {
    const uint32_t body_len = 16u + 34u + size;
    uint8_t *p = g_stream_buf;
    memcpy(p + 0, &ver_inst, 2);
    memcpy(p + 2, &rec_type, 2);
    memcpy(p + 4, &body_len, 4);
    memset(p + 8, 0x01, 16);
    uint8_t *mh = p + 24;
    memcpy(mh + 0, &size, 4);
    memcpy(mh + 4, rc, 16);
    memcpy(mh + 20, pt, 8);
    memcpy(mh + 28, &size, 4);
    mh[32] = 0xFE; // uncompressed
    mh[33] = 0xFE;
    memcpy(p + 58, data, size);

    IStream *stm = SHCreateMemStream(g_stream_buf, 58u + size);
    if (stm) {
      ComGuard stm_guard(stm);
      try {
        void *pib = nullptr;
        if (g_fload_blip(bt, &pib, stm, nullptr) && pib) {
          ComGuard pib_guard(pib);
          if (run_exercise) {
            exercise_mso_blip(pib, bt, h);
          }
        }
      } catch (...) {
      }
    }
  }

  // Path B: zlib-compressed (compression=0x00) -> exercises MSO.dll's FLoadMHeader + FLoadPrimary + zlib inflate
  if (run_zlib && size <= 262144u) {
    uint32_t zlen = encode_zlib_stored(data, size, g_stream_buf + 58);
    const uint32_t body_len = 16u + 34u + zlen;
    uint8_t *p = g_stream_buf;
    memcpy(p + 0, &ver_inst, 2);
    memcpy(p + 2, &rec_type, 2);
    memcpy(p + 4, &body_len, 4);
    memset(p + 8, 0x02, 16);
    uint8_t *mh = p + 24;
    memcpy(mh + 0, &size, 4);
    memcpy(mh + 4, rc, 16);
    memcpy(mh + 20, pt, 8);
    memcpy(mh + 28, &zlen, 4);
    mh[32] = 0x00; // zlib compressed!
    mh[33] = 0xFE;

    IStream *stm = SHCreateMemStream(g_stream_buf, 58u + zlen);
    if (stm) {
      ComGuard stm_guard(stm);
      try {
        void *pib = nullptr;
        if (g_fload_blip(bt, &pib, stm, nullptr) && pib) {
          ComGuard pib_guard(pib);
          auto **vt = *reinterpret_cast<void ***>(pib);
          if (bt == 2) {
            using FnHemf = HENHMETAFILE(__cdecl *)(void *, HDC, const wchar_t *, void *);
            HENHMETAFILE h_out = reinterpret_cast<FnHemf>(vt[25])(pib, nullptr, nullptr, nullptr);
            if (h_out) DeleteEnhMetaFile(h_out);
          } else {
            using FnHmf = HMETAFILE(__cdecl *)(void *, const wchar_t *, unsigned long, void *);
            HMETAFILE h_out = reinterpret_cast<FnHmf>(vt[24])(pib, nullptr, 0, nullptr);
            if (h_out) DeleteMetaFile(h_out);
          }
        }
      } catch (...) {
      }
    }
  }
}

// Wrap raw DIB (or BMP with 14-byte BITMAPFILEHEADER stripped) into an MS-ODRAW OfficeArtBlipDIB
// stream (recType=0xF01F, 17-byte header: 16B UID + 1B 0xFF tag) and load via MsoFLoadBlip(bt=7).
// Directly exercises GDIDibBlip::FCloneWithRotation and GIFBMC::FFlush / ProtoBMC::CbOA via FExport(10/6/5).
static void fuzz_dib_blip(const uint8_t *data, uint32_t size, uint32_t h) {
  if (!data || size < 12 || size > MAX_SAMPLE_SIZE) return;
  const uint8_t *dib = data;
  uint32_t dib_size = size;
  if (size > 14 && data[0] == 'B' && data[1] == 'M') {
    dib = data + 14;
    dib_size = size - 14;
  }
  if (dib_size < 12) return;

  const uint16_t ver_inst = static_cast<uint16_t>(0x7A8u << 4);
  const uint16_t rec_type = 0xF01Fu;
  const uint32_t body_len = 17u + dib_size;
  uint8_t *p = g_stream_buf;
  memcpy(p + 0, &ver_inst, 2);
  memcpy(p + 2, &rec_type, 2);
  memcpy(p + 4, &body_len, 4);
  memset(p + 8, 0x03, 16);
  p[24] = 0xFF; // OfficeArtBlipDIB tag byte
  memcpy(p + 25, dib, dib_size);

  // Optional campaign filter for known MSO.DLL Heap OOB Read in GPIMAGEHOLDER::FInitBITMAPINFO:
  // Ordinal_31468 validates DIB length via Ordinal_57041 (which clamps biClrUsed to 0 for bpp>=16
  // and to (1<<bpp) for bpp<=8), whereas FInitBITMAPINFO computes pBits via Ordinal_45964 using
  // unclamped biClrUsed*4, passing an out-of-bounds pBits pointer to Gdiplus::Bitmap::Bitmap.
  if (g_skip_known_dib_oob && dib_size >= 40u) {
    uint32_t bi_size = 0, bi_clr_used = 0;
    uint16_t bi_bpp = 0;
    memcpy(&bi_size, p + 25 + 0, 4);
    memcpy(&bi_bpp, p + 25 + 14, 2);
    memcpy(&bi_clr_used, p + 25 + 32, 4);
    if (bi_size == 40u && bi_clr_used > 0u && bi_clr_used <= 256u) {
      if (bi_bpp >= 16u || (bi_bpp > 0u && bi_bpp <= 8u && bi_clr_used > (1u << bi_bpp))) {
        uint32_t clamped = (bi_bpp >= 16u) ? 0u : (1u << bi_bpp);
        memcpy(p + 25 + 32, &clamped, 4);
        uint32_t bi_clr_imp = 0;
        memcpy(&bi_clr_imp, p + 25 + 36, 4);
        if (bi_clr_imp > clamped) {
          memcpy(p + 25 + 36, &clamped, 4);
        }
      }
    }
  }

  IStream *stm = SHCreateMemStream(g_stream_buf, 25u + dib_size);
  if (!stm) return;
  ComGuard stm_guard(stm);
  try {
    void *pib = nullptr;
    if (g_fload_blip(7, &pib, stm, nullptr) && pib) {
      ComGuard pib_guard(pib);
      exercise_mso_blip(pib, 7, h);
    }
  } catch (...) {
  }
}

// Feed raw fuzz bytes directly as an MS-ODRAW blip stream (with optional 8B FBH)
// to exercise MsoFLoadBlip / MetafileBlip::FLoadMHeader malformed-header & zlib error paths.
static void fuzz_raw_msodraw_stream(const uint8_t *data, uint32_t size) {
  if (!data || size < 16 || size > MAX_SAMPLE_SIZE) return;
  // Pass raw buffer directly when it already looks like an FBH (0xF01A / 0xF01B)
  // or wrap with a minimal 8-byte FBH so MSO.dll parses fuzzed UID + MetafileHeader + zlib bytes.
  uint16_t rec_type_at_2 = 0;
  memcpy(&rec_type_at_2, data + 2, 2);
  bool has_fbh = (rec_type_at_2 == 0xF01Au || rec_type_at_2 == 0xF01Bu);

  if (has_fbh) {
    int bt = (rec_type_at_2 == 0xF01Au) ? 2 : 3;
    IStream *stm = SHCreateMemStream(data, size);
    if (!stm) return;
    try {
      void *pib = nullptr;
      if (g_fload_blip(bt, &pib, stm, nullptr) && pib) {
        static_cast<IUnknown *>(pib)->Release();
      }
    } catch (...) {
    }
    stm->Release();
    return;
  }

  // Wrap raw fuzzed bytes behind an 8-byte EMF FBH (so bytes[0..49] fuzz UID + MetafileHeader + compression byte)
  const uint16_t ver_inst = static_cast<uint16_t>(0x3D4u << 4);
  const uint16_t rec_type = 0xF01Au;
  memcpy(g_stream_buf + 0, &ver_inst, 2);
  memcpy(g_stream_buf + 2, &rec_type, 2);
  memcpy(g_stream_buf + 4, &size, 4);
  memcpy(g_stream_buf + 8, data, size);
  IStream *stm = SHCreateMemStream(g_stream_buf, 8u + size);
  if (!stm) return;
  try {
    void *pib = nullptr;
    if (g_fload_blip(2, &pib, stm, nullptr) && pib) {
      static_cast<IUnknown *>(pib)->Release();
    }
  } catch (...) {
  }
  stm->Release();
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

  const uint32_t h = sample_hash32(g_sample_buf, sample_size);
  const uint32_t route = h & 7u;

  // Try parsing input as EMF in memory
  HENHMETAFILE hemf = SetEnhMetaFileBits(sample_size, g_sample_buf);
  if (hemf) {
    try {
      // Fast direct EMF APIs (~20 us total): always execute
      if (g_fset_extent) {
        RECT rc = {};
        POINT pt = {};
        unsigned long fl = 0;
        g_fset_extent(false, hemf, &rc, &pt, &fl);
      }
      if (g_gpi_init_hemf && g_gpi_clean) {
        HENHMETAFILE hemf_gpi = SetEnhMetaFileBits(sample_size, g_sample_buf);
        if (hemf_gpi) {
          uint8_t holder[256] = {};
          if (g_gpi_init_hemf(holder, hemf_gpi)) {
            g_gpi_clean(holder);
          }
          DeleteEnhMetaFile(hemf_gpi);
        }
      }
      g_cb_oa_hemf(hemf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));

      // Route the heavy Content.MSO-backed blip pipelines deterministically by sample hash
      // (avoid running multiple redundant blip creations + 2x exercise_mso_blip on every iter).
      if (g_full_mode || route < 4u) {
        void *pib = nullptr;
        if (g_fcreate_emf_blip(&pib, hemf, nullptr) && pib) {
          ComGuard pib_guard(pib);
          exercise_mso_blip(pib, 2, h);
        }
      }
      if ((g_full_mode || route == 7u) && g_hr_create_blip) {
        HENHMETAFILE hemf_hr = SetEnhMetaFileBits(sample_size, g_sample_buf);
        if (hemf_hr) {
          void *pib2 = nullptr;
          if (g_hr_create_blip(hemf_hr, 0, &pib2, nullptr) >= 0 && pib2) {
            if (g_try_conv_blip) g_try_conv_blip(0, &pib2, nullptr);
            if (pib2) static_cast<IUnknown *>(pib2)->Release();
          }
          DeleteEnhMetaFile(hemf_hr);
        }
      }
      if (g_enable_docex && g_docex_create && g_docex_createdoc && g_docex_add_emf) {
        static StubDocExporterSite s_site;
        static void *s_pex = nullptr;
        static std::wstring s_pdf_path;
        if (!s_pex) {
          wchar_t tmp_dir[MAX_PATH] = {};
          GetTempPathW(MAX_PATH, tmp_dir);
          wchar_t buf[MAX_PATH] = {};
          swprintf(buf, MAX_PATH, L"%lsmso_docex_%lu.pdf", tmp_dir, GetCurrentProcessId());
          s_pdf_path = buf;
          g_docex_create(0, &s_pex, &s_site, L"fuzz");
        }
        if (s_pex) {
          if (g_docex_createdoc(s_pex, s_pdf_path.c_str(), nullptr, 0) >= 0) {
            unsigned int pg = 0;
            g_docex_add_emf(s_pex, hemf, 612.0f, 792.0f, &pg);
          }
          if (g_docex_reuse) g_docex_reuse(s_pex);
        }
      }
    } catch (...) {
    }
    DeleteEnhMetaFile(hemf);
  }

  // Try parsing input as WMF in memory (strip 22-byte Placeable Aldus header 0x9AC6CDD7 if present)
  const uint8_t *wmf_ptr = g_sample_buf;
  uint32_t wmf_size = sample_size;
  bool is_placeable_wmf = false;
  if (sample_size > 22) {
    uint32_t magic = 0;
    memcpy(&magic, g_sample_buf, sizeof(magic));
    if (magic == 0x9AC6CDD7u) {
      is_placeable_wmf = true;
      wmf_ptr = g_sample_buf + 22;
      wmf_size = sample_size - 22;
    }
  }
  HMETAFILE hmf = SetMetaFileBitsEx(wmf_size, wmf_ptr);
  if (hmf) {
    try {
      uint8_t mfi[256] = {};
      g_fscan_wmf(hmf, mfi);
      if (g_fget_wmf_bounds) {
        RECT rc = {};
        g_fget_wmf_bounds(hmf, &rc);
      }
      if (g_gpi_init_hwmf && g_gpi_clean) {
        HMETAFILE hmf_gpi = SetMetaFileBitsEx(wmf_size, wmf_ptr);
        if (hmf_gpi) {
          uint8_t holder[256] = {};
          RECT rc = {0, 0, 100, 100};
          POINT pt = {100, 100};
          if (g_gpi_init_hwmf(holder, hmf_gpi, &rc, &pt)) {
            g_gpi_clean(holder);
          }
          DeleteMetaFile(hmf_gpi);
        }
      }
      g_cb_oa_hmf(hmf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
    } catch (...) {
    }
    DeleteMetaFile(hmf);
  }

  // Pure in-memory Base64 blip sniffer/loader (HrLoadBlipFromBase64Wz) for samples <= 32 KB
  if (g_hr_load_base64 && sample_size >= 16 && sample_size <= 32768u &&
      (g_full_mode || ((h >> 8) & 15u) == 0u)) {
    static const wchar_t kB64[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    wchar_t *out = g_b64_buf;
    uint32_t i = 0;
    for (; i + 2 < sample_size; i += 3) {
      uint32_t v = (static_cast<uint32_t>(g_sample_buf[i]) << 16) |
                   (static_cast<uint32_t>(g_sample_buf[i + 1]) << 8) |
                   static_cast<uint32_t>(g_sample_buf[i + 2]);
      *out++ = kB64[(v >> 18) & 63];
      *out++ = kB64[(v >> 12) & 63];
      *out++ = kB64[(v >> 6) & 63];
      *out++ = kB64[v & 63];
    }
    if (i < sample_size) {
      uint32_t v = static_cast<uint32_t>(g_sample_buf[i]) << 16;
      if (i + 1 < sample_size) v |= static_cast<uint32_t>(g_sample_buf[i + 1]) << 8;
      *out++ = kB64[(v >> 18) & 63];
      *out++ = kB64[(v >> 12) & 63];
      *out++ = (i + 1 < sample_size) ? kB64[(v >> 6) & 63] : L'=';
      *out++ = L'=';
    }
    *out = L'\0';
    try {
      void *pib_b64 = nullptr;
      if (g_hr_load_base64(g_b64_buf, 0, &pib_b64, nullptr) >= 0 && pib_b64) {
        ComGuard pib_guard(pib_b64);
        exercise_mso_blip(pib_b64, 7, h);
      }
    } catch (...) {
    }
  }

  // GPIMAGEHOLDER::FInitIStream on raw bytes (~5-13 us, always run)
  if (g_gpi_init_istream && g_gpi_clean && sample_size >= 16) {
    IStream *raw_stm = SHCreateMemStream(g_sample_buf, sample_size);
    if (raw_stm) {
      try {
        uint8_t holder[256] = {};
        if (g_gpi_init_istream(holder, raw_stm)) {
          g_gpi_clean(holder);
        }
      } catch (...) {
      }
      raw_stm->Release();
    }
  }

  // IStream blip loading + MS-ODRAW raw header fuzzing
  if (sample_size >= 18) {
    if (hemf != nullptr) {
      bool run_uncomp = g_full_mode || (route == 4u || route == 5u);
      bool run_zlib   = g_full_mode || (route == 6u);
      if (run_uncomp || run_zlib) {
        fuzz_via_istream(g_sample_buf, sample_size, 2, h, run_uncomp, run_zlib, true);
      }
    } else if (hmf != nullptr || is_placeable_wmf) {
      bool run_uncomp = g_full_mode || ((h & 3u) != 3u);
      bool run_zlib   = g_full_mode || ((h & 3u) == 3u);
      fuzz_via_istream(wmf_ptr, wmf_size, 3, h, run_uncomp, run_zlib, true);
    } else {
      // Malformed / non-GDI input: avoid running expensive GDI draw loops on every invalid mutation
      bool run_uncomp = g_full_mode || ((h & 3u) == 0u);
      bool run_zlib   = g_full_mode || ((h & 7u) == 1u);
      if (run_uncomp || run_zlib) {
        fuzz_via_istream(g_sample_buf, sample_size, 2, h, run_uncomp, run_zlib, g_full_mode || (((h >> 12) & 3u) == 0u));
      }
      // Exercise GDIDibBlip::FCloneWithRotation & GIFBMC::FFlush / ProtoBMC::CbOA on raw DIB/BMP inputs
      uint32_t first_u32 = 0;
      memcpy(&first_u32, g_sample_buf, 4);
      bool looks_like_dib = (g_sample_buf[0] == 'B' && g_sample_buf[1] == 'M') ||
                            first_u32 == 12u || first_u32 == 40u || first_u32 == 108u || first_u32 == 124u;
      if (g_full_mode || looks_like_dib || ((h & 7u) == 3u)) {
        fuzz_dib_blip(g_sample_buf, sample_size, h);
      }
    }
    fuzz_raw_msodraw_stream(g_sample_buf, sample_size);
  }

  // Optionally also exercise file-path API (MsoPibFromWzOptions) in -f or -m mode
  if (g_include_file_api && sample_size >= 18) {
    if (!g_use_shared_memory && name && *name) {
      std::wstring wpath = utf8_to_wide(name);
      try {
        void *pib = g_pib_from_wz(wpath.c_str(), 0, nullptr, nullptr, 0);
        if (pib) static_cast<IUnknown *>(pib)->Release();
      } catch (...) {
      }
    } else if (g_use_shared_memory) {
      static std::wstring s_tmp_emf;
      static std::wstring s_tmp_wmf;
      if (s_tmp_emf.empty()) {
        wchar_t tmp_dir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmp_dir);
        wchar_t buf[MAX_PATH] = {};
        swprintf(buf, MAX_PATH, L"%lsmso_mf_%lu.emf", tmp_dir, GetCurrentProcessId());
        s_tmp_emf = buf;
        swprintf(buf, MAX_PATH, L"%lsmso_mf_%lu.wmf", tmp_dir, GetCurrentProcessId());
        s_tmp_wmf = buf;
      }
      bool is_wmf = is_placeable_wmf || (hmf != nullptr && hemf == nullptr);
      const std::wstring &tmp_path = is_wmf ? s_tmp_wmf : s_tmp_emf;
      HANDLE hf = CreateFileW(tmp_path.c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
      if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, g_sample_buf, sample_size, &written, nullptr);
        CloseHandle(hf);
        try {
          void *pib = g_pib_from_wz(tmp_path.c_str(), 0, nullptr, nullptr, 0);
          if (pib) static_cast<IUnknown *>(pib)->Release();
        } catch (...) {
        }
      }
    }
  }

  // Immediately delete any Content.MSO temp files created by MSO.dll during this iteration
  cleanup_mso_tmp_files();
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
  printf("  Fuzz mode:       %s [--mso-dir <dir>] [--full] [--skip-known-dib-oob] [--include-file-api] [-q] <-f|-m> <file|shmem>\n", prog);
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
    } else if (strcmp(argv[i], "--docex") == 0) {
      g_enable_docex = true;
    } else if (strcmp(argv[i], "--full") == 0) {
      g_full_mode = true;
    } else if (strcmp(argv[i], "--skip-known-dib-oob") == 0) {
      g_skip_known_dib_oob = true;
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

  if (g_gdiplus_token) {
    Gdiplus::GdiplusShutdown(g_gdiplus_token);
    g_gdiplus_token = 0;
  }
  CoUninitialize();
  return rc;
}
