#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <gdiplus.h>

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
static constexpr uintptr_t ORD_MSO_FLOAD_BLIP         = 50755; // int __cdecl MsoFLoadBlip(MSOBLIPTYPE, IMsoBlip**, IStream*, MSOABORT*)

using FnCbOAFromHemf        = int(__cdecl *)(HENHMETAFILE, uint8_t *, int);
using FnCbOAFromHmf         = int(__cdecl *)(HMETAFILE, uint8_t *, int);
using FnFScanMetaFileRecord = int(__cdecl *)(HMETAFILE, uint8_t *);
using FnMsoFCreateEmfBlip   = int(__cdecl *)(void **, HENHMETAFILE, void *);
using FnMsoPibFromWzOptions = void *(__cdecl *)(const wchar_t *, uint32_t, void *, const wchar_t *, int);
using FnMsoFLoadBlip        = int(__cdecl *)(int, void **, IStream *, void *);

static HMODULE g_hmso = nullptr;
static FnCbOAFromHemf        g_cb_oa_hemf       = nullptr;
static FnCbOAFromHmf         g_cb_oa_hmf        = nullptr;
static FnFScanMetaFileRecord g_fscan_wmf        = nullptr;
static FnMsoFCreateEmfBlip   g_fcreate_emf_blip = nullptr;
static FnMsoPibFromWzOptions g_pib_from_wz      = nullptr;
static FnMsoFLoadBlip        g_fload_blip       = nullptr;

static uint8_t g_oa_buf[65536];
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];
static uint8_t g_stream_buf[64 + MAX_SAMPLE_SIZE];
static uint8_t g_dib_bits[64 * 64 * 4];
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

  g_cb_oa_hemf       = get_ordinal<FnCbOAFromHemf>(g_hmso, ORD_CBOA_FROM_HENHMETAFILE);
  g_cb_oa_hmf        = get_ordinal<FnCbOAFromHmf>(g_hmso, ORD_CBOA_FROM_HMETAFILE);
  g_fscan_wmf        = get_ordinal<FnFScanMetaFileRecord>(g_hmso, ORD_FSCAN_METAFILE_RECORD);
  g_fcreate_emf_blip = get_ordinal<FnMsoFCreateEmfBlip>(g_hmso, ORD_MSO_FCREATE_EMF_BLIP);
  g_pib_from_wz      = get_ordinal<FnMsoPibFromWzOptions>(g_hmso, ORD_MSO_PIB_FROM_WZ_OPTS);
  g_fload_blip       = get_ordinal<FnMsoFLoadBlip>(g_hmso, ORD_MSO_FLOAD_BLIP);

  if (!g_cb_oa_hemf || !g_cb_oa_hmf || !g_fscan_wmf || !g_fcreate_emf_blip || !g_pib_from_wz || !g_fload_blip) {
    fprintf(stderr, "[!] Failed to resolve one or more MSO.dll metafile ordinal exports\n");
    return false;
  }

  if (!g_quiet) {
    printf("[+] Resolved all 6 metafile ordinal exports from MSO.dll\n");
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

// Exercise IMsoBlip virtual methods (rendering, export, conversion, save, rotation, optimize)
// using exact vtable slots verified against MSO.pdb (16.0.20527.20194).
static void exercise_mso_blip(void *pib, int bt) {
  if (!pib) return;
  auto **vt = *reinterpret_cast<void ***>(pib);

  // [26] GetExtent(POINT*), [28] GetDimensions(POINT*)
  using FnGetPt = void(__cdecl *)(void *, POINT *);
  POINT pt = {};
  reinterpret_cast<FnGetPt>(vt[26])(pib, &pt);
  reinterpret_cast<FnGetPt>(vt[28])(pib, &pt);

  // [31] ProtoBlip::FDrawToDib -> creates MSODC + DIBSection and calls [30] EmfBlip/WmfBlip::FDraw
  using FnDrawToDib = int(__cdecl *)(void *, BITMAPINFO *, void *, const void *, int, void *);
  BITMAPINFO bmi = {};
  bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  bmi.bmiHeader.biWidth = 64;
  bmi.bmiHeader.biHeight = 64;
  bmi.bmiHeader.biPlanes = 1;
  bmi.bmiHeader.biBitCount = 32;
  bmi.bmiHeader.biCompression = BI_RGB;
  bmi.bmiHeader.biSizeImage = sizeof(g_dib_bits);
  uint8_t bdp[256] = {};
  reinterpret_cast<FnDrawToDib>(vt[31])(pib, &bmi, g_dib_bits, bdp, 0, nullptr);
  bdp[0x2C] = 0x20; // alternate playback flag branch in EmfBlip::FDraw
  reinterpret_cast<FnDrawToDib>(vt[31])(pib, &bmi, g_dib_bits, bdp, 0, nullptr);

  // [17] FExport(IStream*, bt, flags, abort) to EMF (2), WMF (3), PNG (6) + [19] FSave
  using FnExport = int(__cdecl *)(void *, IStream *, int, uint64_t, void *);
  using FnSave   = int(__cdecl *)(void *, IStream *, int, const void *);
  IStream *out_stm = SHCreateMemStream(nullptr, 0);
  if (out_stm) {
    LARGE_INTEGER zero = {};
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 2, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 3, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    reinterpret_cast<FnExport>(vt[17])(pib, out_stm, 6, 0, nullptr);
    out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
    if (reinterpret_cast<FnSave>(vt[19])(pib, out_stm, bt, nullptr)) {
      // Feed MSO.dll's own zlib-compressed OfficeArtBlip stream back into MsoFLoadBlip
      // to exercise MSO.dll's compressed MHeader + inflate decompression path.
      out_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
      void *pib_z = nullptr;
      if (g_fload_blip(bt, &pib_z, out_stm, nullptr) && pib_z) {
        auto **vt_z = *reinterpret_cast<void ***>(pib_z);
        if (bt == 2) {
          using FnHemfZ = HENHMETAFILE(__cdecl *)(void *, HDC, const wchar_t *, void *);
          HENHMETAFILE h = reinterpret_cast<FnHemfZ>(vt_z[25])(pib_z, nullptr, nullptr, nullptr);
          if (h) DeleteEnhMetaFile(h);
        } else {
          using FnHmfZ = HMETAFILE(__cdecl *)(void *, const wchar_t *, unsigned long, void *);
          HMETAFILE h = reinterpret_cast<FnHmfZ>(vt_z[24])(pib_z, nullptr, 0, nullptr);
          if (h) DeleteMetaFile(h);
        }
        static_cast<IUnknown *>(pib_z)->Release();
      }
    }
    out_stm->Release();
  }

  // [22] FCloneWithRotation(&pib_rot, axis, angle)
  using FnCloneRot = int(__cdecl *)(void *, void **, int, int);
  void *pib_rot = nullptr;
  if (reinterpret_cast<FnCloneRot>(vt[22])(pib, &pib_rot, 0, 90) && pib_rot) {
    static_cast<IUnknown *>(pib_rot)->Release();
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

// Wrap raw EMF/WMF bytes into an uncompressed MS-ODRAW OfficeArtBlip stream
// (8B FBH + 16B UID + 34B MetafileHeader) and load via MsoFLoadBlip (pure in-memory IStream).
static void fuzz_via_istream(const uint8_t *data, uint32_t size, int bt) {
  if (!data || size == 0 || size > MAX_SAMPLE_SIZE) return;
  const uint16_t ver_inst = (bt == 2) ? static_cast<uint16_t>(0x3D4u << 4) : static_cast<uint16_t>(0x216u << 4);
  const uint16_t rec_type = (bt == 2) ? 0xF01Au : 0xF01Bu;
  const uint32_t body_len = 16u + 34u + size;

  uint8_t *p = g_stream_buf;
  // 8-byte MSOFBH
  memcpy(p + 0, &ver_inst, 2);
  memcpy(p + 2, &rec_type, 2);
  memcpy(p + 4, &body_len, 4);
  // 16-byte MD4UID (non-zero)
  memset(p + 8, 0x01, 16);
  // 34-byte OfficeArtMetafileHeader (uncompressed: compression=0xFE, filter=0xFE)
  uint8_t *mh = p + 24;
  int32_t rc[4] = {0, 0, 100, 100};
  int32_t pt[2] = {1000000, 1000000};
  memcpy(mh + 0, &size, 4);
  memcpy(mh + 4, rc, 16);
  memcpy(mh + 20, pt, 8);
  memcpy(mh + 28, &size, 4);
  mh[32] = 0xFE; // uncompressed
  mh[33] = 0xFE; // filter none
  memcpy(p + 58, data, size);

  IStream *stm = SHCreateMemStream(g_stream_buf, 58u + size);
  if (!stm) return;
  try {
    void *pib = nullptr;
    if (g_fload_blip(bt, &pib, stm, nullptr) && pib) {
      exercise_mso_blip(pib, bt);
      static_cast<IUnknown *>(pib)->Release();
    }
  } catch (...) {
  }
  stm->Release();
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

  // Try parsing input as EMF in memory
  HENHMETAFILE hemf = SetEnhMetaFileBits(sample_size, g_sample_buf);
  if (hemf) {
    try {
      void *pib = nullptr;
      if (g_fcreate_emf_blip(&pib, hemf, nullptr) && pib) {
        exercise_mso_blip(pib, 2);
        static_cast<IUnknown *>(pib)->Release();
      }
      g_cb_oa_hemf(hemf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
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
      g_cb_oa_hmf(hmf, g_oa_buf, static_cast<int>(sizeof(g_oa_buf)));
    } catch (...) {
    }
    DeleteMetaFile(hmf);
  }

  // Pure in-memory IStream blip loading + IMsoBlip rendering/export (zero disk I/O, zero cache leak)
  if (sample_size >= 18) {
    if (hemf != nullptr || (!is_placeable_wmf && hmf == nullptr)) {
      fuzz_via_istream(g_sample_buf, sample_size, 2); // msoblipEMF
    }
    if (hmf != nullptr || is_placeable_wmf) {
      fuzz_via_istream(wmf_ptr, wmf_size, 3); // msoblipWMF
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

  if (g_gdiplus_token) {
    Gdiplus::GdiplusShutdown(g_gdiplus_token);
    g_gdiplus_token = 0;
  }
  CoUninitialize();
  return rc;
}
