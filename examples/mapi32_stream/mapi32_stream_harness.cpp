#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <psapi.h>

#include <algorithm>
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

static const wchar_t *kDefaultOfficeDir =
    L"E:\\office\\artifacts\\staging\\c2r-mec-202611-202612\\16.0.20527.20194\\pe4mec";

static const GUID kIidIMessage =
    {0x00020307, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

#pragma pack(push, 8)
struct MapiInit0 {
  ULONG ulVersion;
  ULONG ulFlags;
};

struct MapiSBinary {
  ULONG cb;
  BYTE *lpb;
};

struct MapiSPropValue {
  ULONG ulPropTag;
  ULONG dwAlignPad;
  union {
    ULONG l;
    USHORT b;
    LPSTR lpszA;
    LPWSTR lpszW;
    FILETIME ft;
    MapiSBinary bin;
    SCODE err;
    uint64_t raw[2];
  } Value;
};

struct MapiSPropTagArray {
  ULONG cValues;
  ULONG aulPropTag[1];
};

struct MapiSRow {
  ULONG ulAdrEntryPad;
  ULONG cValues;
  MapiSPropValue *lpProps;
};

struct MapiSRowSet {
  ULONG cRows;
  MapiSRow aRow[1];
};

struct MapiAdrEntry {
  ULONG ulReserved1;
  ULONG cValues;
  MapiSPropValue *rgPropVals;
};

struct MapiAdrList {
  ULONG cEntries;
  MapiAdrEntry aEntries[1];
};

struct RtfWcsInfo {
  ULONG size;
  ULONG ulFlags;
  ULONG ulInCodePage;
  ULONG ulOutCodePage;
};

struct RtfWcsRetInfo {
  ULONG size;
  ULONG ulStreamFlags;
};
#pragma pack(pop)

// Global state
static unsigned char *g_shm_data = nullptr;
static bool g_use_shared_memory = false;
static bool g_quiet = false;
static bool g_diag = false;
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];

static HMODULE g_hmapi32 = nullptr;

using FnMapiInitialize          = HRESULT(WINAPI *)(void *);
using FnMapiUninitialize        = void(WINAPI *)();
using FnScInitMapiUtil          = HRESULT(WINAPI *)(ULONG);
using FnOverrideMapiResPath     = int(WINAPI *)(LPCWSTR);
using FnMapiAllocateBuffer      = HRESULT(WINAPI *)(ULONG, void **);
using FnMapiAllocateMore        = HRESULT(WINAPI *)(ULONG, void *, void **);
using FnMapiFreeBuffer          = ULONG(WINAPI *)(void *);
using FnMapiGetDefaultMalloc    = IMalloc *(WINAPI *)();
using FnCreateIProp             = HRESULT(WINAPI *)(const IID *, void *, void *, void *, ULONG, void **);
using FnOpenTnefStreamEx        = HRESULT(WINAPI *)(void *, IStream *, LPSTR, ULONG, void *, WORD, void *, void **);
using FnGetTnefStreamCodepage   = HRESULT(WINAPI *)(IStream *, ULONG *, ULONG *);
using FnWrapCompressedRTF       = HRESULT(WINAPI *)(IStream *, ULONG, IStream **);
using FnWrapCompressedRTFEx     = HRESULT(WINAPI *)(IStream *, const RtfWcsInfo *, IStream **, RtfWcsRetInfo *);
using FnFreeProws               = void(WINAPI *)(MapiSRowSet *);
using FnConvertHtmlToHtmlStream = HRESULT(WINAPI *)(IStream *, ULONG, IStream *, ULONG);
using FnConvertHtmlPTStream     = HRESULT(WINAPI *)(IStream *, IStream *, ULONG, ULONG, ULONG, ULONG *);
using FnConvertRTFPTStream      = HRESULT(WINAPI *)(IStream *, IStream *, ULONG, ULONG, ULONG, ULONG *);
using FnOpenIMsgSession         = HRESULT(WINAPI *)(IMalloc *, ULONG, void **);
using FnCloseIMsgSession        = void(WINAPI *)(void *);
using FnOpenIMsgOnIStg          = HRESULT(WINAPI *)(void *, void *, void *, void *, IMalloc *, void *, IStorage *,
                                                    void *, ULONG, ULONG, void **);

static FnMapiInitialize          g_mapi_init       = nullptr;
static FnMapiUninitialize        g_mapi_uninit     = nullptr;
static FnScInitMapiUtil          g_sc_init_util    = nullptr;
static FnOverrideMapiResPath     g_override_res    = nullptr;
static FnMapiAllocateBuffer      g_mapi_alloc      = nullptr;
static FnMapiAllocateMore        g_mapi_alloc_more = nullptr;
static FnMapiFreeBuffer          g_mapi_free       = nullptr;
static FnMapiGetDefaultMalloc    g_get_malloc      = nullptr;
static FnCreateIProp             g_create_iprop    = nullptr;
static FnOpenTnefStreamEx        g_open_tnef_ex    = nullptr;
static FnGetTnefStreamCodepage   g_get_tnef_cp     = nullptr;
static FnWrapCompressedRTF       g_wrap_rtf        = nullptr;
static FnWrapCompressedRTFEx     g_wrap_rtf_ex     = nullptr;
static FnFreeProws               g_free_prows      = nullptr;
static FnConvertHtmlToHtmlStream g_conv_html_html  = nullptr;
static FnConvertHtmlPTStream     g_conv_html_pt    = nullptr;
static FnConvertRTFPTStream      g_conv_rtf_pt     = nullptr;
static FnOpenIMsgSession         g_open_imsg_sess  = nullptr;
static FnCloseIMsgSession        g_close_imsg_sess = nullptr;
static FnOpenIMsgOnIStg          g_open_imsg_istg  = nullptr;

static IMalloc *g_pmalloc   = nullptr;
static void    *g_imsg_sess = nullptr;

// Suppress WER crash dialogs
static LONG WINAPI NoWerUnhandledFilter(EXCEPTION_POINTERS *) {
  return EXCEPTION_EXECUTE_HANDLER;
}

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

static bool init_mapi32(const std::wstring &office_dir) {
  std::wstring mapi_dll = (fs::path(office_dir) / L"MAPI32.DLL").wstring();
  if (!g_quiet) {
    wprintf(L"[*] Office dir : %ls\n", office_dir.c_str());
    wprintf(L"[*] MAPI32.DLL : %ls\n", mapi_dll.c_str());
  }

  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  SetDllDirectoryW(office_dir.c_str());

  g_hmapi32 = LoadLibraryExW(mapi_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!g_hmapi32) {
    fprintf(stderr, "[!] LoadLibraryExW(MAPI32.DLL) failed, err=%lu\n", GetLastError());
    return false;
  }

  g_mapi_init       = reinterpret_cast<FnMapiInitialize>(GetProcAddress(g_hmapi32, "MAPIInitialize"));
  g_mapi_uninit     = reinterpret_cast<FnMapiUninitialize>(GetProcAddress(g_hmapi32, "MAPIUninitialize"));
  g_sc_init_util    = reinterpret_cast<FnScInitMapiUtil>(GetProcAddress(g_hmapi32, "ScInitMapiUtil"));
  g_override_res    = reinterpret_cast<FnOverrideMapiResPath>(GetProcAddress(g_hmapi32, "OverrideMAPIResourcePath"));
  g_mapi_alloc      = reinterpret_cast<FnMapiAllocateBuffer>(GetProcAddress(g_hmapi32, "MAPIAllocateBuffer"));
  g_mapi_alloc_more = reinterpret_cast<FnMapiAllocateMore>(GetProcAddress(g_hmapi32, "MAPIAllocateMore"));
  g_mapi_free       = reinterpret_cast<FnMapiFreeBuffer>(GetProcAddress(g_hmapi32, "MAPIFreeBuffer"));
  g_get_malloc      = reinterpret_cast<FnMapiGetDefaultMalloc>(GetProcAddress(g_hmapi32, "MAPIGetDefaultMalloc"));
  g_create_iprop    = reinterpret_cast<FnCreateIProp>(GetProcAddress(g_hmapi32, "CreateIProp"));
  g_open_tnef_ex    = reinterpret_cast<FnOpenTnefStreamEx>(GetProcAddress(g_hmapi32, "OpenTnefStreamEx"));
  g_get_tnef_cp     = reinterpret_cast<FnGetTnefStreamCodepage>(GetProcAddress(g_hmapi32, "GetTnefStreamCodepage"));
  g_wrap_rtf        = reinterpret_cast<FnWrapCompressedRTF>(GetProcAddress(g_hmapi32, "WrapCompressedRTFStream"));
  g_wrap_rtf_ex     = reinterpret_cast<FnWrapCompressedRTFEx>(GetProcAddress(g_hmapi32, "WrapCompressedRTFStreamEx"));
  g_free_prows      = reinterpret_cast<FnFreeProws>(GetProcAddress(g_hmapi32, "FreeProws"));
  g_conv_html_html  = reinterpret_cast<FnConvertHtmlToHtmlStream>(GetProcAddress(g_hmapi32, "ConvertHtmlToHtmlStream"));
  g_conv_html_pt    = reinterpret_cast<FnConvertHtmlPTStream>(GetProcAddress(g_hmapi32, "ConvertHtmlPTStream"));
  g_conv_rtf_pt     = reinterpret_cast<FnConvertRTFPTStream>(GetProcAddress(g_hmapi32, "ConvertRTFPTStream"));
  g_open_imsg_sess  = reinterpret_cast<FnOpenIMsgSession>(GetProcAddress(g_hmapi32, "OpenIMsgSession"));
  g_close_imsg_sess = reinterpret_cast<FnCloseIMsgSession>(GetProcAddress(g_hmapi32, "CloseIMsgSession"));
  g_open_imsg_istg  = reinterpret_cast<FnOpenIMsgOnIStg>(GetProcAddress(g_hmapi32, "OpenIMsgOnIStg"));

  if (g_override_res) {
    const fs::path res_candidates[] = {
        fs::path(office_dir) / L"1033" / L"MAPIR.DLL",
        fs::path(office_dir) / L"MAPIR.DLL",
        fs::path(L"C:\\Program Files\\Microsoft Office\\root\\Office16\\1033\\MAPIR.DLL"),
        fs::path(office_dir) / L"outllibr.dll",
    };
    std::error_code ec;
    for (const auto &cand : res_candidates) {
      if (fs::exists(cand, ec)) {
        g_override_res(cand.c_str());
        break;
      }
    }
  }

  if (g_mapi_init) {
    MapiInit0 mi = {0, 0x00000048u}; // MAPI_NO_COINIT | skip HrEnsureMsoInited
    HRESULT hr = g_mapi_init(&mi);
    if (FAILED(hr) && g_sc_init_util) {
      hr = g_sc_init_util(0);
    }
    if (!g_quiet) {
      printf("[*] MAPIInitialize hr=0x%08lx\n", static_cast<unsigned long>(hr));
    }
  } else if (g_sc_init_util) {
    g_sc_init_util(0);
  }

  if (g_get_malloc) {
    g_pmalloc = g_get_malloc();
  }
  if (g_open_imsg_sess && g_pmalloc) {
    HRESULT hr = g_open_imsg_sess(g_pmalloc, 0, &g_imsg_sess);
    if (!g_quiet) {
      printf("[*] OpenIMsgSession hr=0x%08lx sess=%p\n", static_cast<unsigned long>(hr), g_imsg_sess);
    }
  }

  if (!g_quiet) {
    printf("[+] External parsers ready: TNEF=%d RTF=%d HTML=%d MSG=%d\n",
           g_open_tnef_ex ? 1 : 0, g_wrap_rtf_ex ? 1 : 0,
           g_conv_html_html ? 1 : 0, g_open_imsg_istg ? 1 : 0);
  }
  return g_open_tnef_ex != nullptr || g_wrap_rtf_ex != nullptr || g_open_imsg_istg != nullptr;
}

static bool setup_shmem(const char *name) {
  HANDLE map_file = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
  if (!map_file) {
    fprintf(stderr, "[!] OpenFileMappingA(%s) failed, err=%lu\n", name, GetLastError());
    return false;
  }
  g_shm_data = static_cast<unsigned char *>(
      MapViewOfFile(map_file, FILE_MAP_ALL_ACCESS, 0, 0, 0));
  CloseHandle(map_file);
  if (!g_shm_data) {
    fprintf(stderr, "[!] MapViewOfFile failed, err=%lu\n", GetLastError());
    return false;
  }
  return true;
}

static uint32_t read_file_bytes(const char *path, uint8_t *out, uint32_t max_len) {
  HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE) return 0;
  LARGE_INTEGER fsz = {};
  uint32_t total = 0;
  if (GetFileSizeEx(hf, &fsz) && fsz.QuadPart > 0) {
    total = static_cast<uint32_t>(std::min<LONGLONG>(fsz.QuadPart, max_len));
    DWORD read = 0;
    if (!ReadFile(hf, out, total, &read, nullptr)) total = 0;
    else total = read;
  }
  CloseHandle(hf);
  return total;
}

static void free_rowset(MapiSRowSet *rows) {
  if (!rows) return;
  if (g_free_prows) {
    g_free_prows(rows);
    return;
  }
  if (g_mapi_free) {
    for (ULONG i = 0; i < rows->cRows; ++i) {
      if (rows->aRow[i].lpProps) g_mapi_free(rows->aRow[i].lpProps);
    }
    g_mapi_free(rows);
  }
}

static void drain_stream(IStream *stm, int max_chunks = 8) {
  if (!stm) return;
  uint8_t tmp[4096];
  ULONG rd = 0;
  for (int i = 0; i < max_chunks; ++i) {
    if (FAILED(stm->Read(tmp, sizeof(tmp), &rd)) || rd == 0) break;
  }
}

static void inspect_imessage(IUnknown *pmsg, int depth) {
  if (!pmsg || depth > 2) return;
  auto **vt = *reinterpret_cast<void ***>(pmsg);
  using FnGetPropList = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, MapiSPropTagArray **);
  using FnGetProps    = HRESULT(STDMETHODCALLTYPE *)(void *, MapiSPropTagArray *, ULONG, ULONG *, MapiSPropValue **);
  using FnOpenProp    = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, const IID *, ULONG, ULONG, IUnknown **);
  using FnGetTable    = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, IUnknown **);
  using FnOpenAttach  = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, const IID *, ULONG, IUnknown **);
  using FnQueryRows   = HRESULT(STDMETHODCALLTYPE *)(void *, LONG, ULONG, MapiSRowSet **);

  MapiSPropTagArray *tags = nullptr;
  if (SUCCEEDED(reinterpret_cast<FnGetPropList>(vt[6])(pmsg, 0, &tags)) && tags) {
    ULONG cvals = 0;
    MapiSPropValue *vals = nullptr;
    if (SUCCEEDED(reinterpret_cast<FnGetProps>(vt[5])(pmsg, tags, 0, &cvals, &vals)) && vals) {
      if (g_diag && depth == 0) printf("[Diag] IMessage::GetProps cvals=%lu\n", cvals);
      if (g_mapi_free) g_mapi_free(vals);
    }
    if (g_mapi_free) g_mapi_free(tags);
  }

  // Open body / RTF / HTML stream properties via IMAPIProp::OpenProperty (slot 7)
  static const ULONG kBodyStreamTags[] = {
      0x10090102u, // PR_RTF_COMPRESSED
      0x10130102u, // PR_HTML
      0x1000001Fu, // PR_BODY_W
      0x1000001Eu, // PR_BODY_A
  };
  for (ULONG tag : kBodyStreamTags) {
    IUnknown *pstm_unk = nullptr;
    if (SUCCEEDED(reinterpret_cast<FnOpenProp>(vt[7])(pmsg, tag, &IID_IStream, 0, 0, &pstm_unk)) && pstm_unk) {
      auto *stm = static_cast<IStream *>(pstm_unk);
      if (tag == 0x10090102u && g_wrap_rtf) {
        IStream *uncomp = nullptr;
        if (SUCCEEDED(g_wrap_rtf(stm, 0, &uncomp)) && uncomp) {
          drain_stream(uncomp, 8);
          uncomp->Release();
        }
      } else {
        drain_stream(stm, 4);
      }
      stm->Release();
    }
  }

  // Walk Attachment Table -> QueryRows (slot 19) -> OpenAttach -> PR_ATTACH_DATA_BIN / PR_ATTACH_DATA_OBJ
  IUnknown *att_tbl = nullptr;
  if (SUCCEEDED(reinterpret_cast<FnGetTable>(vt[14])(pmsg, 0, &att_tbl)) && att_tbl) {
    auto **tvt = *reinterpret_cast<void ***>(att_tbl);
    MapiSRowSet *rows = nullptr;
    if (SUCCEEDED(reinterpret_cast<FnQueryRows>(tvt[19])(att_tbl, 4, 0, &rows)) && rows) {
      for (ULONG r = 0; r < rows->cRows && r < 4; ++r) {
        ULONG attach_num = r;
        for (ULONG c = 0; c < rows->aRow[r].cValues; ++c) {
          if (rows->aRow[r].lpProps[c].ulPropTag == 0x0E210003u /* PR_ATTACH_NUM */) {
            attach_num = rows->aRow[r].lpProps[c].Value.l;
            break;
          }
        }
        IUnknown *patt = nullptr;
        if (SUCCEEDED(reinterpret_cast<FnOpenAttach>(vt[15])(pmsg, attach_num, nullptr, 0, &patt)) && patt) {
          auto **avt = *reinterpret_cast<void ***>(patt);
          MapiSPropTagArray *atags = nullptr;
          if (SUCCEEDED(reinterpret_cast<FnGetPropList>(avt[6])(patt, 0, &atags)) && atags) {
            ULONG acvals = 0;
            MapiSPropValue *avals = nullptr;
            if (SUCCEEDED(reinterpret_cast<FnGetProps>(avt[5])(patt, atags, 0, &acvals, &avals)) && avals) {
              if (g_mapi_free) g_mapi_free(avals);
            }
            if (g_mapi_free) g_mapi_free(atags);
          }
          IUnknown *bin_stm = nullptr;
          if (SUCCEEDED(reinterpret_cast<FnOpenProp>(avt[7])(patt, 0x37010102u /* PR_ATTACH_DATA_BIN */,
                                                              &IID_IStream, 0, 0, &bin_stm)) && bin_stm) {
            drain_stream(static_cast<IStream *>(bin_stm), 4);
            bin_stm->Release();
          }
          if (depth < 2) {
            IUnknown *emb_msg = nullptr;
            if (SUCCEEDED(reinterpret_cast<FnOpenProp>(avt[7])(patt, 0x3701000Du /* PR_ATTACH_DATA_OBJ */,
                                                                &kIidIMessage, 0, 0, &emb_msg)) && emb_msg) {
              inspect_imessage(emb_msg, depth + 1);
              emb_msg->Release();
            }
          }
          patt->Release();
        }
      }
      free_rowset(rows);
    }
    att_tbl->Release();
  }

  // Walk Recipient Table -> QueryRows (slot 19)
  IUnknown *rcp_tbl = nullptr;
  if (SUCCEEDED(reinterpret_cast<FnGetTable>(vt[18])(pmsg, 0, &rcp_tbl)) && rcp_tbl) {
    auto **tvt = *reinterpret_cast<void ***>(rcp_tbl);
    MapiSRowSet *rows = nullptr;
    if (SUCCEEDED(reinterpret_cast<FnQueryRows>(tvt[19])(rcp_tbl, 8, 0, &rows)) && rows) {
      free_rowset(rows);
    }
    rcp_tbl->Release();
  }
}

// 1. External TNEF (winmail.dat) parser: GetTnefStreamCodepage + OpenTnefStreamEx + ITnef::ExtractProps
static void exercise_tnef(const uint8_t *buf, uint32_t len) {
  if (g_get_tnef_cp) {
    IStream *cp_stm = SHCreateMemStream(buf, len);
    if (cp_stm) {
      ULONG cp = 0, sub_cp = 0;
      HRESULT hr = g_get_tnef_cp(cp_stm, &cp, &sub_cp);
      if (g_diag) {
        printf("[Diag] GetTnefStreamCodepage hr=0x%08lx cp=%lu sub=%lu\n",
               static_cast<unsigned long>(hr), cp, sub_cp);
      }
      cp_stm->Release();
    }
  }

  if (!g_open_tnef_ex || !g_open_imsg_istg || !g_imsg_sess || !g_pmalloc) return;
  ILockBytes *lb = nullptr;
  if (FAILED(CreateILockBytesOnHGlobal(nullptr, TRUE, &lb)) || !lb) return;
  IStorage *stg = nullptr;
  if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
    IUnknown *pmsg = nullptr;
    if (SUCCEEDED(g_open_imsg_istg(g_imsg_sess, g_mapi_alloc, g_mapi_alloc_more, g_mapi_free,
                                   g_pmalloc, nullptr, stg, nullptr, 0, 0,
                                   reinterpret_cast<void **>(&pmsg))) && pmsg) {
      IStream *stm = SHCreateMemStream(buf, len);
      if (stm) {
        IUnknown *ptnef = nullptr;
        HRESULT hr = g_open_tnef_ex(nullptr, stm, const_cast<char *>("winmail.dat"),
                                      0 /* TNEF_DECODE */, pmsg, 0x1234, nullptr,
                                      reinterpret_cast<void **>(&ptnef));
        if (g_diag) {
          printf("[Diag] OpenTnefStreamEx hr=0x%08lx ptnef=%p\n",
                 static_cast<unsigned long>(hr), static_cast<void *>(ptnef));
        }
        if (SUCCEEDED(hr) && ptnef) {
          auto **vt = *reinterpret_cast<void ***>(ptnef);
          using FnExtractProps = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, MapiSPropTagArray *, void **);
          MapiSPropTagArray exclude = {0, {0}};
          void *problems = nullptr;
          HRESULT hr_ex = reinterpret_cast<FnExtractProps>(vt[4])(ptnef, 1 /* TNEF_PROP_EXCLUDE */, &exclude, &problems);
          if (g_diag) {
            printf("[Diag] ITnef::ExtractProps hr=0x%08lx\n", static_cast<unsigned long>(hr_ex));
          }
          if (problems && g_mapi_free) g_mapi_free(problems);
          if (SUCCEEDED(hr_ex)) {
            inspect_imessage(pmsg, 0);
          }
          ptnef->Release();
        }
        stm->Release();
      }
      pmsg->Release();
    }
    stg->Release();
  }
  lb->Release();
}

// 2. External Compressed RTF (PR_RTF_COMPRESSED / LZFu / MELA) stream parser
static void exercise_compressed_rtf(const uint8_t *buf, uint32_t len, uint32_t h) {
  if (g_wrap_rtf) {
    IStream *comp_stm = SHCreateMemStream(buf, len);
    if (comp_stm) {
      IStream *uncomp_stm = nullptr;
      HRESULT hr = g_wrap_rtf(comp_stm, 0, &uncomp_stm);
      if (g_diag) {
        printf("[Diag] WrapCompressedRTFStream hr=0x%08lx stm=%p\n",
               static_cast<unsigned long>(hr), static_cast<void *>(uncomp_stm));
      }
      if (SUCCEEDED(hr) && uncomp_stm) {
        drain_stream(uncomp_stm, 16);
        uncomp_stm->Release();
      }
      comp_stm->Release();
    }
  }

  if (g_wrap_rtf_ex) {
    IStream *comp_stm = SHCreateMemStream(buf, len);
    if (comp_stm) {
      RtfWcsInfo wcs = {};
      wcs.size = sizeof(RtfWcsInfo);
      wcs.ulFlags = (h & 1u) ? 0u : 0x00000010u /* RTF_WCS_DEFAULT (read-only) */;
      wcs.ulInCodePage = (h & 2u) ? 65001u : 1252u;
      wcs.ulOutCodePage = 65001u;
      RtfWcsRetInfo ret = {};
      ret.size = sizeof(RtfWcsRetInfo);
      IStream *uncomp_stm = nullptr;
      HRESULT hr = g_wrap_rtf_ex(comp_stm, &wcs, &uncomp_stm, &ret);
      if (g_diag) {
        printf("[Diag] WrapCompressedRTFStreamEx hr=0x%08lx flags=0x%lx\n",
               static_cast<unsigned long>(hr), ret.ulStreamFlags);
      }
      if (SUCCEEDED(hr) && uncomp_stm) {
        drain_stream(uncomp_stm, 16);
        uncomp_stm->Release();
      }
      comp_stm->Release();
    }
  }
}

// 3. External HTML / RTF mail body stream converters
static void exercise_html_rtf_converters(const uint8_t *buf, uint32_t len, uint32_t h) {
  if (g_conv_html_html) {
    IStream *in_stm = SHCreateMemStream(buf, len);
    IStream *out_stm = SHCreateMemStream(nullptr, 0);
    if (in_stm && out_stm) {
      ULONG cp_in = (h & 1u) ? 65001u : 1252u;
      HRESULT hr = g_conv_html_html(in_stm, cp_in, out_stm, 65001u);
      if (g_diag) {
        printf("[Diag] ConvertHtmlToHtmlStream(cp=%lu) hr=0x%08lx\n", cp_in, static_cast<unsigned long>(hr));
      }
    }
    if (in_stm) in_stm->Release();
    if (out_stm) out_stm->Release();
  }

  if (g_conv_html_pt) {
    IStream *in_stm = SHCreateMemStream(buf, len);
    IStream *out_stm = SHCreateMemStream(nullptr, 0);
    if (in_stm && out_stm) {
      ULONG cb_out = 0;
      HRESULT hr = g_conv_html_pt(in_stm, out_stm, 65001u, 1200u, 0, &cb_out);
      if (g_diag) {
        printf("[Diag] ConvertHtmlPTStream hr=0x%08lx cb=%lu\n", static_cast<unsigned long>(hr), cb_out);
      }
    }
    if (in_stm) in_stm->Release();
    if (out_stm) out_stm->Release();
  }

  if (g_conv_rtf_pt) {
    IStream *in_stm = SHCreateMemStream(buf, len);
    IStream *out_stm = SHCreateMemStream(nullptr, 0);
    if (in_stm && out_stm) {
      ULONG cb_out = 0;
      HRESULT hr = g_conv_rtf_pt(in_stm, out_stm, 1252u, 1200u, 0, &cb_out);
      if (g_diag) {
        printf("[Diag] ConvertRTFPTStream hr=0x%08lx cb=%lu\n", static_cast<unsigned long>(hr), cb_out);
      }
    }
    if (in_stm) in_stm->Release();
    if (out_stm) out_stm->Release();
  }
}

// 4. External .msg OLE Compound Document parser (OpenIMsgOnIStg)
static void exercise_ole_msg(const uint8_t *buf, uint32_t len) {
  if (!g_open_imsg_istg || !g_imsg_sess || !g_pmalloc) return;

  HGLOBAL hglob = GlobalAlloc(GMEM_MOVEABLE, len);
  if (!hglob) return;
  void *dst = GlobalLock(hglob);
  if (!dst) {
    GlobalFree(hglob);
    return;
  }
  memcpy(dst, buf, len);
  GlobalUnlock(hglob);

  ILockBytes *lb = nullptr;
  if (FAILED(CreateILockBytesOnHGlobal(hglob, TRUE, &lb)) || !lb) {
    GlobalFree(hglob);
    return;
  }

  IStorage *stg = nullptr;
  HRESULT hr_stg = StgOpenStorageOnILockBytes(lb, nullptr,
                                              STGM_READ | STGM_SHARE_EXCLUSIVE,
                                              nullptr, 0, &stg);
  if (SUCCEEDED(hr_stg) && stg) {
    IUnknown *pmsg = nullptr;
    HRESULT hr_msg = g_open_imsg_istg(g_imsg_sess, g_mapi_alloc, g_mapi_alloc_more, g_mapi_free,
                                      g_pmalloc, nullptr, stg, nullptr, 0, 0,
                                      reinterpret_cast<void **>(&pmsg));
    if (g_diag) {
      printf("[Diag] OpenIMsgOnIStg hr=0x%08lx pmsg=%p\n",
             static_cast<unsigned long>(hr_msg), static_cast<void *>(pmsg));
    }
    if (SUCCEEDED(hr_msg) && pmsg) {
      inspect_imessage(pmsg, 0);
      pmsg->Release();
    }
    stg->Release();
  }
  lb->Release();
}

extern "C" __declspec(dllexport) __declspec(noinline) void fuzz(const char *name) {
  uint32_t sample_size = 0;
  if (g_use_shared_memory) {
    if (!g_shm_data) return;
    memcpy(&sample_size, g_shm_data, sizeof(sample_size));
    if (sample_size == 0 || sample_size > MAX_SAMPLE_SIZE) return;
    memcpy(g_sample_buf, g_shm_data + sizeof(sample_size), sample_size);
  } else {
    sample_size = read_file_bytes(name, g_sample_buf, MAX_SAMPLE_SIZE);
    if (sample_size == 0) return;
  }

  const uint8_t *buf = g_sample_buf;
  const uint32_t len = sample_size;
  const uint32_t h = sample_hash32(buf, len);

  // Format-aware fast dispatch so valid external mail/file seeds hit their target parser first
  bool is_tnef = (len >= 4 && buf[0] == 0x78 && buf[1] == 0x9F && buf[2] == 0x3E && buf[3] == 0x22);
  bool is_ole  = (len >= 8 && buf[0] == 0xD0 && buf[1] == 0xCF && buf[2] == 0x11 && buf[3] == 0xE0);
  bool is_lzfu = (len >= 12 && (memcmp(buf + 8, "LZFu", 4) == 0 || memcmp(buf + 8, "MELA", 4) == 0));
  bool is_rtf  = (len >= 5 && memcmp(buf, "{\\rtf", 5) == 0);
  bool is_html = (len >= 2 && (buf[0] == '<' || (buf[0] == 0xEF && len >= 4 && buf[3] == '<')));

  if (is_tnef) {
    exercise_tnef(buf, len);
  } else if (is_ole) {
    exercise_ole_msg(buf, len);
  } else if (is_lzfu) {
    exercise_compressed_rtf(buf, len, h);
  } else if (is_rtf || is_html) {
    exercise_html_rtf_converters(buf, len, h);
  } else {
    // Mutated / headerless inputs: exercise all external parsers across routes
    switch (h & 3u) {
      case 0: exercise_tnef(buf, len); break;
      case 1: exercise_compressed_rtf(buf, len, h); break;
      case 2: exercise_html_rtf_converters(buf, len, h); break;
      case 3: exercise_ole_msg(buf, len); break;
    }
  }
}

static bool write_seed_file(const fs::path &p, const void *data, size_t size) {
  HANDLE hf = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                          nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE) return false;
  DWORD written = 0;
  BOOL ok = WriteFile(hf, data, static_cast<DWORD>(size), &written, nullptr);
  CloseHandle(hf);
  return ok && written == size;
}

static void append_u32(std::vector<uint8_t> &v, uint32_t x) {
  size_t off = v.size();
  v.resize(off + 4);
  memcpy(v.data() + off, &x, 4);
}

static void append_u16(std::vector<uint8_t> &v, uint16_t x) {
  size_t off = v.size();
  v.resize(off + 2);
  memcpy(v.data() + off, &x, 2);
}

static bool compress_rtf_lzfu(const char *rtf_text, std::vector<uint8_t> &out) {
  if (!g_wrap_rtf || !rtf_text) return false;
  IStream *comp_stm = SHCreateMemStream(nullptr, 0);
  if (!comp_stm) return false;
  IStream *uncomp_stm = nullptr;
  bool ok = false;
  if (SUCCEEDED(g_wrap_rtf(comp_stm, 0x00000001u /* MAPI_MODIFY */, &uncomp_stm)) && uncomp_stm) {
    ULONG written = 0;
    if (SUCCEEDED(uncomp_stm->Write(rtf_text, static_cast<ULONG>(strlen(rtf_text)), &written))) {
      uncomp_stm->Commit(STGC_DEFAULT);
    }
    uncomp_stm->Release();
    STATSTG st = {};
    if (SUCCEEDED(comp_stm->Stat(&st, STATFLAG_NONAME)) && st.cbSize.QuadPart > 0 && st.cbSize.QuadPart < 262144) {
      LARGE_INTEGER zero = {};
      comp_stm->Seek(zero, STREAM_SEEK_SET, nullptr);
      out.resize(static_cast<size_t>(st.cbSize.QuadPart));
      ULONG rd = 0;
      if (SUCCEEDED(comp_stm->Read(out.data(), static_cast<ULONG>(out.size()), &rd)) && rd > 0) {
        out.resize(rd);
        ok = true;
      }
    }
  }
  comp_stm->Release();
  return ok;
}

static bool build_msg_seed(const fs::path &out_path, bool with_rich_props, bool with_nested_msg,
                           std::vector<uint8_t> *out_tnef = nullptr) {
  if (!g_open_imsg_istg || !g_imsg_sess || !g_pmalloc) return false;
  ILockBytes *lb = nullptr;
  if (FAILED(CreateILockBytesOnHGlobal(nullptr, TRUE, &lb)) || !lb) return false;
  bool ok = false;
  IStorage *stg = nullptr;
  if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
    IUnknown *pmsg = nullptr;
    if (SUCCEEDED(g_open_imsg_istg(g_imsg_sess, g_mapi_alloc, g_mapi_alloc_more, g_mapi_free,
                                   g_pmalloc, nullptr, stg, nullptr, 0, 0, reinterpret_cast<void **>(&pmsg))) && pmsg) {
      auto **vt = *reinterpret_cast<void ***>(pmsg);
      using FnSave        = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG);
      using FnSetProps    = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, MapiSPropValue *, void **);
      using FnOpenProp    = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, const IID *, ULONG, ULONG, IUnknown **);
      using FnCreateAtt   = HRESULT(STDMETHODCALLTYPE *)(void *, const IID *, ULONG, ULONG *, IUnknown **);
      using FnModifyRecip = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, MapiAdrList *);

      const char *html_body = "<html><body><h1>Outlook</h1><p>Rich <b>MSG</b> &amp; table</p></body></html>";
      std::vector<uint8_t> lzfu_rtf;
      compress_rtf_lzfu("{\\rtf1\\ansi\\ansicpg1252\\fromhtml1{\\fonttbl{\\f0 Calibri;}}\\f0 Hello MAPI MSG\\par}", lzfu_rtf);

      MapiSPropValue props[6] = {};
      ULONG nprops = 0;
      props[nprops].ulPropTag = 0x001A001Eu; // PR_MESSAGE_CLASS_A
      props[nprops++].Value.lpszA = const_cast<char *>(with_nested_msg ? "IPM.Note.SMIME" : "IPM.Note");
      props[nprops].ulPropTag = 0x0037001Fu; // PR_SUBJECT_W
      props[nprops++].Value.lpszW = const_cast<wchar_t *>(with_rich_props ? L"Rich MAPI MSG Seed \x4E2D\x6587" : L"MAPI MSG Seed");
      props[nprops].ulPropTag = 0x1000001Fu; // PR_BODY_W
      props[nprops++].Value.lpszW = const_cast<wchar_t *>(L"Plain body text line 1\r\nLine 2.");
      if (with_rich_props) {
        props[nprops].ulPropTag = 0x10130102u; // PR_HTML
        props[nprops].Value.bin.cb = static_cast<ULONG>(strlen(html_body));
        props[nprops++].Value.bin.lpb = reinterpret_cast<BYTE *>(const_cast<char *>(html_body));
        if (!lzfu_rtf.empty()) {
          props[nprops].ulPropTag = 0x10090102u; // PR_RTF_COMPRESSED
          props[nprops].Value.bin.cb = static_cast<ULONG>(lzfu_rtf.size());
          props[nprops++].Value.bin.lpb = lzfu_rtf.data();
        }
        props[nprops].ulPropTag = 0x0C1A001Fu; // PR_SENDER_NAME_W
        props[nprops++].Value.lpszW = const_cast<wchar_t *>(L"Alice Sender");
      }
      reinterpret_cast<FnSetProps>(vt[8])(pmsg, nprops, props, nullptr);

      if (with_rich_props) {
        // Add recipient via ModifyRecipients (slot 19)
        MapiSPropValue rprops[4] = {};
        rprops[0].ulPropTag = 0x0C150003u; // PR_RECIPIENT_TYPE (MAPI_TO = 1)
        rprops[0].Value.l = 1;
        rprops[1].ulPropTag = 0x3001001Fu; // PR_DISPLAY_NAME_W
        rprops[1].Value.lpszW = const_cast<wchar_t *>(L"Bob Recipient");
        rprops[2].ulPropTag = 0x3002001Fu; // PR_ADDRTYPE_W
        rprops[2].Value.lpszW = const_cast<wchar_t *>(L"SMTP");
        rprops[3].ulPropTag = 0x3003001Fu; // PR_EMAIL_ADDRESS_W
        rprops[3].Value.lpszW = const_cast<wchar_t *>(L"bob@example.com");
        MapiAdrList al = {};
        al.cEntries = 1;
        al.aEntries[0].cValues = 4;
        al.aEntries[0].rgPropVals = rprops;
        reinterpret_cast<FnModifyRecip>(vt[19])(pmsg, 0x00000002u /* MODRECIP_ADD */, &al);

        // Add binary attachment via CreateAttach (slot 16)
        ULONG att_num = 0;
        IUnknown *patt = nullptr;
        if (SUCCEEDED(reinterpret_cast<FnCreateAtt>(vt[16])(pmsg, nullptr, 0, &att_num, &patt)) && patt) {
          auto **avt = *reinterpret_cast<void ***>(patt);
          const char *att_bytes = "Attachment payload 0123456789ABCDEF";
          MapiSPropValue aprops[4] = {};
          aprops[0].ulPropTag = 0x37050003u; // PR_ATTACH_METHOD (ATTACH_BY_VALUE = 1)
          aprops[0].Value.l = 1;
          aprops[1].ulPropTag = 0x3704001Fu; // PR_ATTACH_FILENAME_W
          aprops[1].Value.lpszW = const_cast<wchar_t *>(L"note.txt");
          aprops[2].ulPropTag = 0x3707001Fu; // PR_ATTACH_LONG_FILENAME_W
          aprops[2].Value.lpszW = const_cast<wchar_t *>(L"attachment_note.txt");
          aprops[3].ulPropTag = 0x37010102u; // PR_ATTACH_DATA_BIN
          aprops[3].Value.bin.cb = static_cast<ULONG>(strlen(att_bytes));
          aprops[3].Value.bin.lpb = reinterpret_cast<BYTE *>(const_cast<char *>(att_bytes));
          reinterpret_cast<FnSetProps>(avt[8])(patt, 4, aprops, nullptr);
          reinterpret_cast<FnSave>(avt[4])(patt, 0);
          patt->Release();
        }
      }

      if (with_nested_msg) {
        // Add embedded IMessage attachment (ATTACH_EMBEDDED_MSG = 5)
        ULONG att_num = 0;
        IUnknown *patt = nullptr;
        if (SUCCEEDED(reinterpret_cast<FnCreateAtt>(vt[16])(pmsg, nullptr, 0, &att_num, &patt)) && patt) {
          auto **avt = *reinterpret_cast<void ***>(patt);
          MapiSPropValue aprops[2] = {};
          aprops[0].ulPropTag = 0x37050003u; // PR_ATTACH_METHOD = ATTACH_EMBEDDED_MSG
          aprops[0].Value.l = 5;
          aprops[1].ulPropTag = 0x3001001Fu; // PR_DISPLAY_NAME_W
          aprops[1].Value.lpszW = const_cast<wchar_t *>(L"Nested Message");
          reinterpret_cast<FnSetProps>(avt[8])(patt, 2, aprops, nullptr);
          IUnknown *emb = nullptr;
          if (SUCCEEDED(reinterpret_cast<FnOpenProp>(avt[7])(patt, 0x3701000Du /* PR_ATTACH_DATA_OBJ */,
                                                              &kIidIMessage, 0, 0x00000003u /* MAPI_CREATE | MAPI_MODIFY */,
                                                              &emb)) && emb) {
            auto **evt = *reinterpret_cast<void ***>(emb);
            MapiSPropValue eprops[2] = {};
            eprops[0].ulPropTag = 0x001A001Eu;
            eprops[0].Value.lpszA = const_cast<char *>("IPM.Note");
            eprops[1].ulPropTag = 0x0037001Fu;
            eprops[1].Value.lpszW = const_cast<wchar_t *>(L"Inner Embedded Subject");
            reinterpret_cast<FnSetProps>(evt[8])(emb, 2, eprops, nullptr);
            reinterpret_cast<FnSave>(evt[4])(emb, 0);
            emb->Release();
          }
          reinterpret_cast<FnSave>(avt[4])(patt, 0);
          patt->Release();
        }
      }

      reinterpret_cast<FnSave>(vt[4])(pmsg, 0);

      // Optionally encode this rich IMessage into a real TNEF winmail.dat seed!
      if (out_tnef && g_open_tnef_ex) {
        IStream *tstm = SHCreateMemStream(nullptr, 0);
        if (tstm) {
          IUnknown *ptnef = nullptr;
          if (SUCCEEDED(g_open_tnef_ex(nullptr, tstm, const_cast<char *>("winmail.dat"),
                                       0x00000002u /* TNEF_ENCODE */, pmsg, 0x5678, nullptr,
                                       reinterpret_cast<void **>(&ptnef))) && ptnef) {
            auto **tvt = *reinterpret_cast<void ***>(ptnef);
            using FnAddProps = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, ULONG, void *, MapiSPropTagArray *);
            using FnFinish   = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, WORD *, void **);
            MapiSPropTagArray excl = {0, {0}};
            reinterpret_cast<FnAddProps>(tvt[3])(ptnef, 1 /* TNEF_PROP_EXCLUDE */, 0, nullptr, &excl);
            WORD key_out = 0;
            void *probs = nullptr;
            reinterpret_cast<FnFinish>(tvt[6])(ptnef, 0, &key_out, &probs);
            if (probs && g_mapi_free) g_mapi_free(probs);
            ptnef->Release();
            STATSTG st = {};
            if (SUCCEEDED(tstm->Stat(&st, STATFLAG_NONAME)) && st.cbSize.QuadPart > 0 && st.cbSize.QuadPart < 262144) {
              LARGE_INTEGER zero = {};
              tstm->Seek(zero, STREAM_SEEK_SET, nullptr);
              out_tnef->resize(static_cast<size_t>(st.cbSize.QuadPart));
              ULONG rd = 0;
              if (SUCCEEDED(tstm->Read(out_tnef->data(), static_cast<ULONG>(out_tnef->size()), &rd)) && rd > 0) {
                out_tnef->resize(rd);
              }
            }
          }
          tstm->Release();
        }
      }

      pmsg->Release();
    }
    stg->Commit(STGC_DEFAULT);
    stg->Release();
  }
  HGLOBAL hg = nullptr;
  if (SUCCEEDED(GetHGlobalFromILockBytes(lb, &hg)) && hg) {
    SIZE_T sz = GlobalSize(hg);
    void *ptr = GlobalLock(hg);
    if (ptr && sz > 0) {
      ok = write_seed_file(out_path, ptr, sz);
    }
    if (ptr) GlobalUnlock(hg);
  }
  lb->Release();
  return ok;
}

static bool generate_seeds(const std::wstring &out_dir) {
  std::error_code ec;
  fs::create_directories(out_dir, ec);

  // 1. Basic TNEF (winmail.dat) with version + codepage + class + subject + attachment
  {
    std::vector<uint8_t> tnef;
    append_u32(tnef, 0x223E9F78u);
    append_u16(tnef, 0x0001u);
    auto add_attr = [&](uint8_t lvl, uint32_t id, const void *data, uint32_t sz) {
      tnef.push_back(lvl);
      append_u32(tnef, id);
      append_u32(tnef, sz);
      const auto *p = static_cast<const uint8_t *>(data);
      uint16_t csum = 0;
      for (uint32_t i = 0; i < sz; ++i) {
        tnef.push_back(p[i]);
        csum = static_cast<uint16_t>(csum + p[i]);
      }
      append_u16(tnef, csum);
    };
    uint32_t ver = 0x00010000u;
    add_attr(1, 0x00089006u /* attTnefVersion */, &ver, 4);
    uint32_t cp[2] = {1252u, 0u};
    add_attr(1, 0x00069007u /* attOemCodepage */, cp, 8);
    const char *cls = "IPM.Note";
    add_attr(1, 0x00078008u /* attMessageClass */, cls, static_cast<uint32_t>(strlen(cls) + 1));
    write_seed_file(fs::path(out_dir) / L"seed_tnef.dat", tnef.data(), tnef.size());

    // Extended TNEF with subject, body, attachment renddata/title/data
    const char *subj = "TNEF Subject Test";
    add_attr(1, 0x00018004u /* attSubject */, subj, static_cast<uint32_t>(strlen(subj) + 1));
    const char *body = "TNEF body text\r\n";
    add_attr(1, 0x0002800Cu /* attBody */, body, static_cast<uint32_t>(strlen(body) + 1));
    uint8_t rend[14] = {0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x20, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00};
    add_attr(2, 0x00069002u /* attAttachRenddata */, rend, sizeof(rend));
    const char *att_title = "report.txt";
    add_attr(2, 0x00018010u /* attAttachTitle */, att_title, static_cast<uint32_t>(strlen(att_title) + 1));
    const char *att_data = "Hello TNEF attachment content!";
    add_attr(2, 0x0006800Fu /* attAttachData */, att_data, static_cast<uint32_t>(strlen(att_data)));
    write_seed_file(fs::path(out_dir) / L"seed_tnef_attach.dat", tnef.data(), tnef.size());
  }

  // 2. Compressed RTF seeds (MELA uncompressed + real LZFu compressed)
  {
    const char *rtf = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\f0 Hello MAPI RTF!\\par}";
    uint32_t rlen = static_cast<uint32_t>(strlen(rtf));
    std::vector<uint8_t> mela(16 + rlen);
    uint32_t hdr[4] = {12u + rlen, rlen, 0x414C454Du /* MELA */, 0u};
    memcpy(mela.data(), hdr, 16);
    memcpy(mela.data() + 16, rtf, rlen);
    write_seed_file(fs::path(out_dir) / L"seed_mela.rtfbin", mela.data(), mela.size());

    std::vector<uint8_t> lzfu1, lzfu2;
    if (compress_rtf_lzfu(rtf, lzfu1)) {
      write_seed_file(fs::path(out_dir) / L"seed_lzfu_basic.rtfbin", lzfu1.data(), lzfu1.size());
    }
    const char *rtf_complex =
        "{\\rtf1\\ansi\\ansicpg65001\\fromhtml1{\\fonttbl{\\f0\\fswiss Calibri;}{\\f1\\fmodern Consolas;}}"
        "{\\colortbl;\\red0\\green0\\blue255;\\red255\\green0\\blue0;}"
        "{\\*\\htmltag19 <html lang=\"en\">}{\\*\\htmltag64 <p>}\\htmlrtf\\cf1\\u20013?\\u25991?\\htmlrtf0"
        "{\\*\\htmltag72 </p>}{\\pict\\wmetafile8\\picw100\\pich100 010009000003}"
        "{\\object\\objemb{\\*\\objdata 0105000002000000}}\\par}";
    if (compress_rtf_lzfu(rtf_complex, lzfu2)) {
      write_seed_file(fs::path(out_dir) / L"seed_lzfu_fromhtml.rtfbin", lzfu2.data(), lzfu2.size());
    }
  }

  // 3. Rich HTML mail body seeds
  {
    const char *html1 =
        "<html><head><meta charset=\"utf-8\"><style>p{color:#333;}</style></head>"
        "<body><p>Hello <b>Outlook</b> &amp; <a href=\"https://example.com\">link</a></p>"
        "<table><tr><td>Cell 1</td><td>Cell 2</td></tr></table></body></html>";
    write_seed_file(fs::path(out_dir) / L"seed_body.html", html1, strlen(html1));

    const char *html2 =
        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\">"
        "<style>.a{font-family:'Segoe UI',sans-serif;margin:0;}</style></head>"
        "<body><!-- comment --><div class=\"a\" style=\"color:rgb(1,2,3)\">&#65;&#x4E2D;&nbsp;&lt;&gt;&quot;"
        "<ul><li>Item 1</li><li>Item 2<br><img src=\"cid:img1@example.com\" alt=\"pic\"></li></ul>"
        "<blockquote cite=\"mid:1\">Quoted</blockquote></div></body></html>";
    write_seed_file(fs::path(out_dir) / L"seed_body_complex.html", html2, strlen(html2));
  }

  // 4. Rich RTF mail body seeds
  {
    const char *rtf1 =
        "{\\rtf1\\ansi\\ansicpg1252\\fromhtml1{\\fonttbl{\\f0 Calibri;}}"
        "{\\colortbl;\\red0\\green0\\blue255;}\\cf1\\u20013?Hello RTF\\par}";
    write_seed_file(fs::path(out_dir) / L"seed_body.rtf", rtf1, strlen(rtf1));

    const char *rtf2 =
        "{\\rtf1\\ansi\\ansicpg936\\deff0{\\fonttbl{\\f0\\fnil\\fcharset134 SimSun;}}"
        "{\\stylesheet{\\s0 Normal;}{\\s1 Heading 1;}}"
        "{\\*\\listtable{\\list\\listtemplateid1{\\listlevel\\levelnfc0{\\leveltext\\'02\\'00.;}}}}"
        "\\trowd\\cellx2000\\cellx4000\\intbl A\\cell B\\cell\\row"
        "{\\field{\\*\\fldinst HYPERLINK \"https://example.com\"}{\\fldrslt Click}}\\bin4 ABCD\\par}";
    write_seed_file(fs::path(out_dir) / L"seed_body_cjk_table.rtf", rtf2, strlen(rtf2));
  }

  // 5. Real OLE Compound Document .msg seeds + real TNEF_ENCODE winmail.dat seeds
  std::vector<uint8_t> tnef_rich, tnef_nested;
  build_msg_seed(fs::path(out_dir) / L"seed_sample.msg", false, false, nullptr);
  build_msg_seed(fs::path(out_dir) / L"seed_msg_rich.msg", true, false, &tnef_rich);
  if (!tnef_rich.empty()) {
    write_seed_file(fs::path(out_dir) / L"seed_tnef_rich.dat", tnef_rich.data(), tnef_rich.size());
  }
  build_msg_seed(fs::path(out_dir) / L"seed_msg_nested.msg", true, true, &tnef_nested);
  if (!tnef_nested.empty()) {
    write_seed_file(fs::path(out_dir) / L"seed_tnef_nested.dat", tnef_nested.data(), tnef_nested.size());
  }

  if (!g_quiet) {
    wprintf(L"[+] Generated rich external MAPI32 seeds in %ls\n", out_dir.c_str());
  }
  return true;
}

static void print_usage(const char *prog) {
  printf("Usage:\n");
  printf("  Fuzz mode:       %s [--office-dir <dir>] [-q] [--diag] <-f|-m> <file|shmem>\n", prog);
  printf("  Generate seeds:  %s [--office-dir <dir>] --gen-seeds <out_dir>\n", prog);
  printf("  Benchmark:       %s [--office-dir <dir>] --bench <N> <sample_file>\n", prog);
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
  _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
  SetUnhandledExceptionFilter(NoWerUnhandledFilter);

  std::wstring office_dir = kDefaultOfficeDir;
  bool fuzz_mode = false;
  char *fuzz_arg = nullptr;
  std::string seed_dir;
  int bench_iters = 0;
  std::string bench_file;

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      print_usage(argv[0]);
      return 0;
    } else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) {
      g_quiet = true;
    } else if (strcmp(argv[i], "--diag") == 0) {
      g_diag = true;
    } else if (strcmp(argv[i], "--office-dir") == 0 && i + 1 < argc) {
      office_dir = utf8_to_wide(argv[++i]);
    } else if (strcmp(argv[i], "--gen-seeds") == 0 && i + 1 < argc) {
      seed_dir = argv[++i];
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
      bench_file = argv[i];
    }
  }

  if (!init_mapi32(office_dir)) {
    CoUninitialize();
    return 1;
  }

  int rc = 0;
  if (!seed_dir.empty()) {
    rc = generate_seeds(utf8_to_wide(seed_dir.c_str())) ? 0 : 1;
  } else if (bench_iters > 0 && !bench_file.empty()) {
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < bench_iters; ++i) {
      fuzz(bench_file.c_str());
    }
    QueryPerformanceCounter(&t1);
    double elapsed = static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
    printf("[Bench] %d iters in %.4f s (%.1f exec/s)\n",
           bench_iters, elapsed, elapsed > 0 ? bench_iters / elapsed : 0.0);
  } else if (fuzz_mode) {
    if (g_use_shared_memory && !setup_shmem(fuzz_arg)) {
      CoUninitialize();
      return 1;
    }
    fuzz(fuzz_arg);
  } else if (!bench_file.empty()) {
    g_use_shared_memory = false;
    fuzz(bench_file.c_str());
  } else {
    print_usage(argv[0]);
  }

  if (g_imsg_sess && g_close_imsg_sess) g_close_imsg_sess(g_imsg_sess);
  if (g_mapi_uninit) g_mapi_uninit();
  CoUninitialize();
  return rc;
}
