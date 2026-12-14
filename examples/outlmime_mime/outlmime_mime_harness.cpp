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

// Optional structured bundle magic "OMM1" for driving MAPIToMIMEStm / TNEF / S-MIME routes
static constexpr uint32_t OMM_MAGIC = 0x314D4D4Fu; // "OMM1" LE

static const wchar_t *kDefaultOfficeDir =
    L"E:\\office\\artifacts\\staging\\c2r-mec-202611-202612\\16.0.20527.20194\\pe4mec";

// COM CLSIDs / IIDs for outlmime.dll
static const GUID kClsidIConverterSession =
    {0x4e3a7680, 0xb77a, 0x11d0, {0x9d, 0xa5, 0x00, 0xc0, 0x4f, 0xd6, 0x56, 0x85}};
static const GUID kIidIConverterSession =
    {0x4b401570, 0xb77b, 0x11d0, {0x9d, 0xa5, 0x00, 0xc0, 0x4f, 0xd6, 0x56, 0x85}};
static const GUID kIidIMessage =
    {0x00020307, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID kIidIMAPIProp =
    {0x00020303, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

// MAPI property types & tags
static constexpr uint16_t kPtLong       = 0x0003;
static constexpr uint16_t kPtBoolean    = 0x000B;
static constexpr uint16_t kPtString8    = 0x001E;
static constexpr uint16_t kPtUnicode    = 0x001F;
static constexpr uint16_t kPtSysTime    = 0x0040;
static constexpr uint16_t kPtBinary     = 0x0102;
static constexpr uint16_t kPtError      = 0x000A;

static constexpr uint32_t kPrImportance         = 0x00170003;
static constexpr uint32_t kPrMessageClassA      = 0x001A001E;
static constexpr uint32_t kPrMessageClassW      = 0x001A001F;
static constexpr uint32_t kPrSubjectA           = 0x0037001E;
static constexpr uint32_t kPrSubjectW           = 0x0037001F;
static constexpr uint32_t kPrClientSubmitTime   = 0x00390040;
static constexpr uint32_t kPrSentRepNameW       = 0x0042001F;
static constexpr uint32_t kPrSentRepAddrTypeW   = 0x0064001F;
static constexpr uint32_t kPrSentRepEmailW      = 0x0065001F;
static constexpr uint32_t kPrConversationTopicW = 0x0070001F;
static constexpr uint32_t kPrTransportHeadersA  = 0x007D001E;
static constexpr uint32_t kPrTnefCorrelationKey = 0x007F0102;
static constexpr uint32_t kPrSenderNameW        = 0x0C1A001F;
static constexpr uint32_t kPrSenderAddrTypeW    = 0x0C1E001F;
static constexpr uint32_t kPrSenderEmailW       = 0x0C1F001F;
static constexpr uint32_t kPrHasAttach          = 0x0E1B000B;
static constexpr uint32_t kPrStoreSupportMask   = 0x340D0003;
static constexpr uint32_t kPrRecipientType      = 0x0C150003;
static constexpr uint32_t kPrDisplayNameW       = 0x3001001F;
static constexpr uint32_t kPrAddrTypeW          = 0x3002001F;
static constexpr uint32_t kPrEmailAddressW      = 0x3003001F;
static constexpr uint32_t kPrSearchKey          = 0x300B0102;
static constexpr uint32_t kPrEntryId            = 0x0FFF0102;
static constexpr uint32_t kPrBodyA              = 0x1000001E;
static constexpr uint32_t kPrBodyW              = 0x1000001F;
static constexpr uint32_t kPrRtfCompressed      = 0x10090102;
static constexpr uint32_t kPrHtml               = 0x10130102;
static constexpr uint32_t kPrInternetMsgIdA     = 0x1035001E;
static constexpr uint32_t kPrInternetCpid       = 0x3FDE0003;
static constexpr uint32_t kPrMessageCodepage    = 0x3FFD0003;
static constexpr uint32_t kPrMessageFlags       = 0x0E070003;
static constexpr uint32_t kPrAttachNum          = 0x0E210003;

static constexpr HRESULT kMapiENotFound = static_cast<HRESULT>(0x8004010F);
static constexpr HRESULT kMapiWErrorsReturned = static_cast<HRESULT>(0x00040380);

#pragma pack(push, 8)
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

struct MapiInit0 {
  ULONG ulVersion;
  ULONG ulFlags;
};
#pragma pack(pop)

// Global state
static unsigned char *g_shm_data = nullptr;
static bool g_use_shared_memory = false;
static bool g_quiet = false;
static bool g_diag = false;
static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];

static HMODULE g_hmapi32 = nullptr;
static HMODULE g_houtlmime = nullptr;

// MAPI32 / OLMAPI32 functions
using FnMapiInitialize      = HRESULT(WINAPI *)(void *);
using FnMapiUninitialize    = void(WINAPI *)();
using FnScInitMapiUtil      = HRESULT(WINAPI *)(ULONG);
using FnOverrideMapiResPath = int(WINAPI *)(LPCWSTR);
using FnMapiAllocateBuffer  = HRESULT(WINAPI *)(ULONG, void **);
using FnMapiAllocateMore    = HRESULT(WINAPI *)(ULONG, void *, void **);
using FnMapiFreeBuffer      = ULONG(WINAPI *)(void *);
using FnFreePadrlist        = void(WINAPI *)(void *);
using FnMapiGetDefaultMalloc = IMalloc *(WINAPI *)();
using FnOpenIMsgSession     = HRESULT(WINAPI *)(IMalloc *, ULONG, void **);
using FnCloseIMsgSession    = void(WINAPI *)(void *);
using FnOpenIMsgOnIStg      = HRESULT(WINAPI *)(void *, void *, void *, void *, IMalloc *, void *, IStorage *,
                                                void *, ULONG, ULONG, void **);

static FnMapiInitialize     g_mapi_init       = nullptr;
static FnMapiUninitialize   g_mapi_uninit     = nullptr;
static FnScInitMapiUtil     g_sc_init_util    = nullptr;
static FnOverrideMapiResPath g_override_res   = nullptr;
static FnMapiAllocateBuffer g_mapi_alloc      = nullptr;
static FnMapiAllocateMore   g_mapi_alloc_more = nullptr;
static FnMapiFreeBuffer     g_mapi_free       = nullptr;
static FnFreePadrlist       g_free_padrlist   = nullptr;
static FnMapiGetDefaultMalloc g_get_malloc    = nullptr;
static FnOpenIMsgSession    g_open_imsg_sess  = nullptr;
static FnCloseIMsgSession   g_close_imsg_sess = nullptr;
static FnOpenIMsgOnIStg     g_open_imsg_istg  = nullptr;

static IMalloc *g_pmalloc   = nullptr;
static void    *g_imsg_sess = nullptr;

// outlmime.dll functions
struct MimeOleAddressList {
  ULONG cAdr;
  void *prgAdr;
};

using FnDllGetClassObject     = HRESULT(WINAPI *)(REFCLSID, REFIID, void **);
using FnMimeOleCreateMessage  = HRESULT(WINAPI *)(IUnknown *, void **);
using FnMimeOleCreateSecurity = HRESULT(WINAPI *)(void **);
using FnMimeOleDecodeHeader   = HRESULT(WINAPI *)(void *, const char *, void *, void *);
using FnMimeOleParseAddrA     = HRESULT(WINAPI *)(DWORD, DWORD, const char *, MimeOleAddressList *);
using FnMimeOleParseAddrW     = HRESULT(WINAPI *)(DWORD, const wchar_t *, MimeOleAddressList *);
using FnDecodeAttrSequenceEx  = BOOL(WINAPI *)(DWORD, LPCSTR, const uint8_t *, DWORD, DWORD, void *, void *, DWORD *);
using FnHrGetMimeStreamForMsg = HRESULT(WINAPI *)(IUnknown *, void *, ULONG, IStream **);
using FnMimeOleGetAllocator   = HRESULT(WINAPI *)(IMalloc **);

static FnDllGetClassObject     g_outl_get_class_obj  = nullptr;
static FnMimeOleCreateMessage  g_mime_create_msg     = nullptr;
static FnMimeOleCreateSecurity g_mime_create_sec     = nullptr;
static FnMimeOleDecodeHeader   g_mime_decode_hdr     = nullptr;
static FnMimeOleParseAddrA     g_mime_parse_addr_a   = nullptr;
static FnMimeOleParseAddrW     g_mime_parse_addr_w   = nullptr;
static FnDecodeAttrSequenceEx  g_decode_attr_seq_ex  = nullptr;
static FnHrGetMimeStreamForMsg g_hr_get_mime_stm     = nullptr;
static FnMimeOleGetAllocator   g_mime_get_alloc      = nullptr;

static IClassFactory *g_conv_factory = nullptr;
static IMalloc       *g_mime_malloc  = nullptr;
static std::vector<DWORD> g_reg_cookies;

// All 8 COM CLSIDs exposed by outlmime.dll!DllGetClassObject
static const GUID kOutlMimeClsids[8] = {
    {0x9eadbd1a, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}}, // IMimeMessage (Outlook)
    {0x9eadbd14, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x9eadbd10, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x9eadbd1c, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x9eadbd1d, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x9eadbd21, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x9eadbd20, 0x447b, 0x4240, {0xa9, 0xdd, 0x73, 0xfe, 0x7c, 0x53, 0xa9, 0x81}},
    {0x4e3a7680, 0xb77a, 0x11d0, {0x9d, 0xa5, 0x00, 0xc0, 0x4f, 0xd6, 0x56, 0x85}}, // IConverterSession
};

// Suppress WER crash dialogs
static LONG WINAPI NoWerUnhandledFilter(EXCEPTION_POINTERS *) {
  return EXCEPTION_EXECUTE_HANDLER;
}

// IAT hook to redirect OLMAPI32.dll -> MAPI32.DLL and OUTLMIME.dll -> loaded outlmime.dll
using FnLoadLibraryA   = HMODULE(WINAPI *)(LPCSTR);
using FnLoadLibraryW   = HMODULE(WINAPI *)(LPCWSTR);
using FnLoadLibraryExA = HMODULE(WINAPI *)(LPCSTR, HANDLE, DWORD);
using FnLoadLibraryExW = HMODULE(WINAPI *)(LPCWSTR, HANDLE, DWORD);
using FnGetModHandleA  = HMODULE(WINAPI *)(LPCSTR);
using FnGetModHandleW  = HMODULE(WINAPI *)(LPCWSTR);

static FnLoadLibraryA   g_orig_LoadLibraryA   = nullptr;
static FnLoadLibraryW   g_orig_LoadLibraryW   = nullptr;
static FnLoadLibraryExA g_orig_LoadLibraryExA = nullptr;
static FnLoadLibraryExW g_orig_LoadLibraryExW = nullptr;
static FnGetModHandleA  g_orig_GetModHandleA  = nullptr;
static FnGetModHandleW  g_orig_GetModHandleW  = nullptr;

static bool is_olmapi_name_a(const char *s) {
  if (!s) return false;
  const char *base = strrchr(s, '\\');
  base = base ? base + 1 : s;
  return _stricmp(base, "OLMAPI32.dll") == 0 || _stricmp(base, "OLMAPI32") == 0 ||
         _stricmp(base, "MAPI32.dll") == 0 || _stricmp(base, "MAPI32") == 0;
}

static bool is_olmapi_name_w(const wchar_t *s) {
  if (!s) return false;
  const wchar_t *base = wcsrchr(s, L'\\');
  base = base ? base + 1 : s;
  return _wcsicmp(base, L"OLMAPI32.dll") == 0 || _wcsicmp(base, L"OLMAPI32") == 0 ||
         _wcsicmp(base, L"MAPI32.dll") == 0 || _wcsicmp(base, L"MAPI32") == 0;
}

static bool is_outlmime_name_a(const char *s) {
  if (!s) return false;
  const char *base = strrchr(s, '\\');
  base = base ? base + 1 : s;
  return _stricmp(base, "outlmime.dll") == 0 || _stricmp(base, "outlmime") == 0;
}

static bool is_outlmime_name_w(const wchar_t *s) {
  if (!s) return false;
  const wchar_t *base = wcsrchr(s, L'\\');
  base = base ? base + 1 : s;
  return _wcsicmp(base, L"outlmime.dll") == 0 || _wcsicmp(base, L"outlmime") == 0;
}

static HMODULE WINAPI HookLoadLibraryA(LPCSTR name) {
  if (g_hmapi32 && is_olmapi_name_a(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_a(name)) return g_houtlmime;
  return g_orig_LoadLibraryA(name);
}

static HMODULE WINAPI HookLoadLibraryW(LPCWSTR name) {
  if (g_hmapi32 && is_olmapi_name_w(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_w(name)) return g_houtlmime;
  return g_orig_LoadLibraryW(name);
}

static HMODULE WINAPI HookLoadLibraryExA(LPCSTR name, HANDLE hFile, DWORD flags) {
  if (g_hmapi32 && is_olmapi_name_a(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_a(name)) return g_houtlmime;
  return g_orig_LoadLibraryExA(name, hFile, flags);
}

static HMODULE WINAPI HookLoadLibraryExW(LPCWSTR name, HANDLE hFile, DWORD flags) {
  if (g_hmapi32 && is_olmapi_name_w(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_w(name)) return g_houtlmime;
  return g_orig_LoadLibraryExW(name, hFile, flags);
}

static HMODULE WINAPI HookGetModHandleA(LPCSTR name) {
  if (g_hmapi32 && is_olmapi_name_a(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_a(name)) return g_houtlmime;
  return g_orig_GetModHandleA(name);
}

static HMODULE WINAPI HookGetModHandleW(LPCWSTR name) {
  if (g_hmapi32 && is_olmapi_name_w(name)) return g_hmapi32;
  if (g_houtlmime && is_outlmime_name_w(name)) return g_houtlmime;
  return g_orig_GetModHandleW(name);
}

static void install_module_loader_hooks(HMODULE target_mod) {
  if (!target_mod) return;
  auto *base = reinterpret_cast<uint8_t *>(target_mod);
  auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
  auto *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return;
  auto &dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress) return;
  auto *imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(base + dir.VirtualAddress);
  for (; imp->Name; ++imp) {
    if (!imp->OriginalFirstThunk || !imp->FirstThunk) continue;
    auto *orig = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imp->OriginalFirstThunk);
    auto *thunk = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imp->FirstThunk);
    for (; orig->u1.AddressOfData; ++orig, ++thunk) {
      if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) continue;
      auto *ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(base + orig->u1.AddressOfData);
      void *repl = nullptr;
      if (strcmp(ibn->Name, "LoadLibraryA") == 0) {
        if (!g_orig_LoadLibraryA) g_orig_LoadLibraryA = reinterpret_cast<FnLoadLibraryA>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookLoadLibraryA);
      } else if (strcmp(ibn->Name, "LoadLibraryW") == 0) {
        if (!g_orig_LoadLibraryW) g_orig_LoadLibraryW = reinterpret_cast<FnLoadLibraryW>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookLoadLibraryW);
      } else if (strcmp(ibn->Name, "LoadLibraryExA") == 0) {
        if (!g_orig_LoadLibraryExA) g_orig_LoadLibraryExA = reinterpret_cast<FnLoadLibraryExA>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookLoadLibraryExA);
      } else if (strcmp(ibn->Name, "LoadLibraryExW") == 0) {
        if (!g_orig_LoadLibraryExW) g_orig_LoadLibraryExW = reinterpret_cast<FnLoadLibraryExW>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookLoadLibraryExW);
      } else if (strcmp(ibn->Name, "GetModuleHandleA") == 0) {
        if (!g_orig_GetModHandleA) g_orig_GetModHandleA = reinterpret_cast<FnGetModHandleA>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookGetModHandleA);
      } else if (strcmp(ibn->Name, "GetModuleHandleW") == 0) {
        if (!g_orig_GetModHandleW) g_orig_GetModHandleW = reinterpret_cast<FnGetModHandleW>(thunk->u1.Function);
        repl = reinterpret_cast<void *>(&HookGetModHandleW);
      }
      if (repl) {
        DWORD oldp = 0;
        if (VirtualProtect(&thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &oldp)) {
          thunk->u1.Function = reinterpret_cast<ULONG_PTR>(repl);
          VirtualProtect(&thunk->u1.Function, sizeof(void *), oldp, &oldp);
        }
      }
    }
  }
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

// ============================================================================
// Lightweight In-Memory COM Mocks for MAPI IMAPITable & IMessage
// ============================================================================

class MockIMAPITable {
public:
  struct Vtbl {
    void *methods[28];
  };
  const Vtbl *vtbl;
  LONG ref_count = 1;
  std::vector<std::vector<MapiSPropValue>> rows;
  std::vector<uint8_t> scratch_entryid;
  size_t cursor = 0;

  MockIMAPITable() : vtbl(GetVtbl()) {}

  static HRESULT STDMETHODCALLTYPE QueryInterface(MockIMAPITable *self, REFIID riid, void **ppv) {
    if (!ppv) return E_INVALIDARG;
    if (IsEqualGUID(riid, IID_IUnknown) || IsEqualGUID(riid, kIidIMAPIProp)) {
      *ppv = self;
      AddRef(self);
      return S_OK;
    }
    *ppv = self;
    AddRef(self);
    return S_OK;
  }
  static ULONG STDMETHODCALLTYPE AddRef(MockIMAPITable *self) {
    return static_cast<ULONG>(InterlockedIncrement(&self->ref_count));
  }
  static ULONG STDMETHODCALLTYPE Release(MockIMAPITable *self) {
    LONG r = InterlockedDecrement(&self->ref_count);
    return static_cast<ULONG>(r);
  }
  static HRESULT STDMETHODCALLTYPE StubNotImpl(MockIMAPITable *) { return E_NOTIMPL; }
  static HRESULT STDMETHODCALLTYPE StubOK(MockIMAPITable *) { return S_OK; }
  static HRESULT STDMETHODCALLTYPE QueryColumns(MockIMAPITable *self, ULONG, MapiSPropTagArray **lpPropTagArray) {
    if (!lpPropTagArray) return E_INVALIDARG;
    *lpPropTagArray = nullptr;
    if (!g_mapi_alloc) return E_FAIL;
    ULONG sz = sizeof(ULONG) + 4 * sizeof(ULONG);
    MapiSPropTagArray *arr = nullptr;
    if (FAILED(g_mapi_alloc(sz, reinterpret_cast<void **>(&arr))) || !arr) return E_OUTOFMEMORY;
    arr->cValues = 4;
    arr->aulPropTag[0] = kPrRecipientType;
    arr->aulPropTag[1] = kPrDisplayNameW;
    arr->aulPropTag[2] = kPrAddrTypeW;
    arr->aulPropTag[3] = kPrEmailAddressW;
    *lpPropTagArray = arr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE GetRowCount(MockIMAPITable *self, ULONG, ULONG *lpulCount) {
    if (lpulCount) *lpulCount = static_cast<ULONG>(self->rows.size());
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE SeekRow(MockIMAPITable *self, ULONG bkOrigin, LONG lRowCount, LONG *lplRowsSought) {
    if (bkOrigin == 0) {
      self->cursor = (lRowCount > 0) ? std::min<size_t>(static_cast<size_t>(lRowCount), self->rows.size()) : 0;
    } else if (bkOrigin == 1) {
      int64_t next = static_cast<int64_t>(self->cursor) + lRowCount;
      self->cursor = static_cast<size_t>(std::clamp<int64_t>(next, 0, static_cast<int64_t>(self->rows.size())));
    } else {
      self->cursor = self->rows.size();
    }
    if (lplRowsSought) *lplRowsSought = 0;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE QueryPosition(MockIMAPITable *self, ULONG *lpulRow, ULONG *lpulNum, ULONG *lpulDen) {
    if (lpulRow) *lpulRow = static_cast<ULONG>(self->cursor);
    if (lpulNum) *lpulNum = static_cast<ULONG>(self->cursor);
    if (lpulDen) *lpulDen = static_cast<ULONG>(std::max<size_t>(1, self->rows.size()));
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE QueryRows(MockIMAPITable *self, LONG lRowCount, ULONG, MapiSRowSet **lppRows) {
    if (!lppRows) return E_INVALIDARG;
    *lppRows = nullptr;
    if (!g_mapi_alloc || !g_mapi_alloc_more) return E_FAIL;

    size_t avail = (self->cursor < self->rows.size()) ? (self->rows.size() - self->cursor) : 0;
    size_t take = (lRowCount > 0) ? std::min<size_t>(avail, static_cast<size_t>(lRowCount)) : 0;
    ULONG sz = static_cast<ULONG>(sizeof(ULONG) + std::max<size_t>(1, take) * sizeof(MapiSRow));
    MapiSRowSet *rs = nullptr;
    HRESULT hr = g_mapi_alloc(sz, reinterpret_cast<void **>(&rs));
    if (FAILED(hr) || !rs) return E_OUTOFMEMORY;
    memset(rs, 0, sz);
    rs->cRows = static_cast<ULONG>(take);
    for (size_t i = 0; i < take; ++i) {
      const auto &src_props = self->rows[self->cursor + i];
      rs->aRow[i].cValues = static_cast<ULONG>(src_props.size());
      if (!src_props.empty()) {
        MapiSPropValue *dst_props = nullptr;
        ULONG psz = static_cast<ULONG>(src_props.size() * sizeof(MapiSPropValue));
        if (SUCCEEDED(g_mapi_alloc_more(psz, rs, reinterpret_cast<void **>(&dst_props))) && dst_props) {
          memcpy(dst_props, src_props.data(), psz);
          rs->aRow[i].lpProps = dst_props;
        } else {
          rs->aRow[i].cValues = 0;
        }
      }
    }
    self->cursor += take;
    *lppRows = rs;
    return S_OK;
  }

  static const Vtbl *GetVtbl() {
    static Vtbl vt = {};
    if (!vt.methods[0]) {
      for (auto &m : vt.methods) m = reinterpret_cast<void *>(&StubOK);
      vt.methods[0]  = reinterpret_cast<void *>(&QueryInterface);
      vt.methods[1]  = reinterpret_cast<void *>(&AddRef);
      vt.methods[2]  = reinterpret_cast<void *>(&Release);
      vt.methods[3]  = reinterpret_cast<void *>(&StubNotImpl);  // GetLastError
      vt.methods[8]  = reinterpret_cast<void *>(&QueryColumns); // QueryColumns
      vt.methods[9]  = reinterpret_cast<void *>(&GetRowCount);  // GetRowCount
      vt.methods[10] = reinterpret_cast<void *>(&SeekRow);      // SeekRow
      vt.methods[12] = reinterpret_cast<void *>(&QueryPosition);// QueryPosition
      vt.methods[13] = reinterpret_cast<void *>(&StubNotImpl);  // FindRow
      vt.methods[19] = reinterpret_cast<void *>(&QueryRows);    // QueryRows
    }
    return &vt;
  }
};

class MockIMessage {
public:
  struct Vtbl {
    void *methods[24];
  };
  const Vtbl *vtbl;
  LONG ref_count = 1;
  std::vector<MapiSPropValue> props;
  std::vector<uint8_t> tnef_corr_buf;
  std::vector<uint8_t> entryid_buf;
  std::vector<uint8_t> rtf_buf;
  std::vector<uint8_t> html_buf;
  std::wstring subj_w;
  std::wstring body_w;
  std::wstring sender_name_w;
  std::wstring sender_email_w;
  std::wstring msg_class_w;
  std::wstring smtp_w;
  std::string msg_class_a;
  std::string inet_msgid_a;
  std::string transport_hdrs_a;
  std::string body_a;
  MockIMAPITable recip_table;
  MockIMAPITable attach_table;
  uint32_t mapi_flags = 0;

  MockIMessage() : vtbl(GetVtbl()) {
    // Initialize single default recipient row for MAPIToMIMEStm
    recip_table.rows.resize(1);
    auto &r = recip_table.rows[0];
    MapiSPropValue p = {};
    p.ulPropTag = kPrRecipientType;
    p.Value.l = 1; // MAPI_TO
    r.push_back(p);

    p = {};
    p.ulPropTag = kPrDisplayNameW;
    p.Value.lpszW = const_cast<wchar_t *>(L"Alice Fuzz");
    r.push_back(p);

    p = {};
    p.ulPropTag = kPrAddrTypeW;
    p.Value.lpszW = const_cast<wchar_t *>(L"SMTP");
    r.push_back(p);

    p = {};
    p.ulPropTag = kPrEmailAddressW;
    p.Value.lpszW = const_cast<wchar_t *>(L"alice@example.com");
    r.push_back(p);
  }

  void configure_from_sample(const uint8_t *data, uint32_t size, uint32_t mode_flags) {
    props.clear();
    recip_table.cursor = 0;
    attach_table.cursor = 0;
    mapi_flags = mode_flags;

    msg_class_a = "IPM.Note";
    msg_class_w = L"IPM.Note";
    smtp_w = L"SMTP";
    inet_msgid_a = "<fuzz-msgid-0001@example.com>";
    transport_hdrs_a = "From: bob@example.com\r\nTo: alice@example.com\r\n\r\n";
    sender_name_w = L"Bob Sender";
    sender_email_w = L"bob@example.com";
    entryid_buf = {0x00, 0x00, 0x00, 0x00, 0x81, 0x2B, 0x1F, 0xA4,
                   0xBE, 0xA3, 0x10, 0x19, 0x9D, 0x6E, 0x00, 0xDD,
                   0x01, 0x0F, 0x54, 0x02, 0x00, 0x00, 0x01, 0x80};

    // Derive PR_TNEF_CORRELATION_KEY (0x007F0102) directly from sample slice (may be non-NUL-terminated!)
    size_t key_len = std::min<size_t>(size, 64);
    tnef_corr_buf.assign(data, data + key_len);
    if (tnef_corr_buf.empty()) tnef_corr_buf = {'k', 'e', 'y'};

    // Derive subject & body_w (including '>' quote lines & long lines for CMimeLineWrapEncoder)
    subj_w = L"Fuzz MIME Subject ";
    size_t subj_take = std::min<size_t>(size, 48);
    for (size_t i = 0; i < subj_take; ++i) {
      wchar_t ch = static_cast<wchar_t>(data[i] ? (data[i] & 0x7Fu) : ' ');
      if (ch < 0x20) ch = L' ';
      subj_w.push_back(ch);
    }

    body_w = L"> Quoted line from sample\r\n";
    body_a = "> Quoted line from sample\r\n";
    size_t body_take = std::min<size_t>(size, 4096);
    for (size_t i = 0; i < body_take; ++i) {
      uint8_t b = data[i];
      body_w.push_back(b ? static_cast<wchar_t>(b) : L' ');
      body_a.push_back(b ? static_cast<char>(b) : ' ');
    }

    html_buf.assign(body_a.begin(), body_a.end());

    // Valid uncompressed LZFu PR_RTF_COMPRESSED payload ("MELA")
    const char *rtf_text = "{\\rtf1\\ansi Hello MIME\\par}";
    uint32_t rtf_len = static_cast<uint32_t>(strlen(rtf_text));
    rtf_buf.resize(16 + rtf_len);
    uint32_t rtf_hdr[4] = {12u + rtf_len, rtf_len, 0x414C454Du /* "MELA" */, 0u};
    memcpy(rtf_buf.data(), rtf_hdr, 16);
    memcpy(rtf_buf.data() + 16, rtf_text, rtf_len);

    auto add_w = [&](uint32_t tag, std::wstring &s) {
      MapiSPropValue p = {};
      p.ulPropTag = tag;
      p.Value.lpszW = s.data();
      props.push_back(p);
    };
    auto add_a = [&](uint32_t tag, std::string &s) {
      MapiSPropValue p = {};
      p.ulPropTag = tag;
      p.Value.lpszA = s.data();
      props.push_back(p);
    };
    auto add_l = [&](uint32_t tag, ULONG v) {
      MapiSPropValue p = {};
      p.ulPropTag = tag;
      p.Value.l = v;
      props.push_back(p);
    };
    auto add_bin = [&](uint32_t tag, std::vector<uint8_t> &v) {
      MapiSPropValue p = {};
      p.ulPropTag = tag;
      p.Value.bin.cb = static_cast<ULONG>(v.size());
      p.Value.bin.lpb = v.empty() ? nullptr : v.data();
      props.push_back(p);
    };

    auto add_b = [&](uint32_t tag, USHORT b) {
      MapiSPropValue p = {};
      p.ulPropTag = tag;
      p.Value.b = b;
      props.push_back(p);
    };

    add_a(kPrMessageClassA, msg_class_a);
    add_w(kPrMessageClassW, msg_class_w);
    add_w(kPrSubjectW, subj_w);
    add_w(kPrConversationTopicW, subj_w);
    add_w(kPrSenderNameW, sender_name_w);
    add_w(kPrSenderAddrTypeW, smtp_w);
    add_w(kPrSenderEmailW, sender_email_w);
    add_w(kPrSentRepNameW, sender_name_w);
    add_w(kPrSentRepAddrTypeW, smtp_w);
    add_w(kPrSentRepEmailW, sender_email_w);
    add_w(kPrBodyW, body_w);
    add_a(kPrBodyA, body_a);
    add_a(kPrInternetMsgIdA, inet_msgid_a);
    add_a(kPrTransportHeadersA, transport_hdrs_a);
    add_bin(kPrTnefCorrelationKey, tnef_corr_buf);
    add_bin(kPrEntryId, entryid_buf);
    add_bin(kPrRtfCompressed, rtf_buf);
    add_bin(kPrHtml, html_buf);
    add_l(kPrImportance, 1);
    add_l(kPrInternetCpid, 65001);
    add_l(kPrMessageCodepage, 1252);
    add_l(kPrMessageFlags, 1);
    add_l(kPrStoreSupportMask, 0x00050800u /* STORE_UNICODE_OK | STORE_HTML_OK | STORE_RTF_OK */);
    add_b(kPrHasAttach, 0);

    MapiSPropValue ft_prop = {};
    ft_prop.ulPropTag = kPrClientSubmitTime;
    ft_prop.Value.ft.dwLowDateTime = 0x12345678;
    ft_prop.Value.ft.dwHighDateTime = 0x01DB0000;
    props.push_back(ft_prop);
  }

  const MapiSPropValue *find_prop(uint32_t tag) const {
    uint32_t id = tag >> 16;
    uint32_t type = tag & 0xFFFFu;
    for (const auto &p : props) {
      if (p.ulPropTag == tag) return &p;
      if ((p.ulPropTag >> 16) == id && type == 0x001E /* PT_UNSPECIFIED or string fallback */) {
        return &p;
      }
    }
    return nullptr;
  }

  static HRESULT STDMETHODCALLTYPE QueryInterface(MockIMessage *self, REFIID riid, void **ppv) {
    if (!ppv) return E_INVALIDARG;
    if (IsEqualGUID(riid, IID_IUnknown) || IsEqualGUID(riid, kIidIMessage) || IsEqualGUID(riid, kIidIMAPIProp)) {
      *ppv = self;
      AddRef(self);
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  static ULONG STDMETHODCALLTYPE AddRef(MockIMessage *self) {
    return static_cast<ULONG>(InterlockedIncrement(&self->ref_count));
  }
  static ULONG STDMETHODCALLTYPE Release(MockIMessage *self) {
    return static_cast<ULONG>(InterlockedDecrement(&self->ref_count));
  }
  static HRESULT STDMETHODCALLTYPE GetLastError(MockIMessage *, HRESULT, ULONG, void **lppError) {
    if (lppError) *lppError = nullptr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE SaveChanges(MockIMessage *, ULONG) { return S_OK; }

  static HRESULT STDMETHODCALLTYPE GetProps(MockIMessage *self, MapiSPropTagArray *lpPropTagArray,
                                            ULONG, ULONG *lpcValues, MapiSPropValue **lppPropArray) {
    if (!lpcValues || !lppPropArray) return E_INVALIDARG;
    *lpcValues = 0;
    *lppPropArray = nullptr;
    if (!g_mapi_alloc || !g_mapi_alloc_more) return E_FAIL;

    ULONG count = lpPropTagArray ? lpPropTagArray->cValues : static_cast<ULONG>(self->props.size());
    if (count == 0) return S_OK;

    MapiSPropValue *out = nullptr;
    if (FAILED(g_mapi_alloc(count * sizeof(MapiSPropValue), reinterpret_cast<void **>(&out))) || !out) {
      return E_OUTOFMEMORY;
    }
    memset(out, 0, count * sizeof(MapiSPropValue));

    bool missing = false;
    for (ULONG i = 0; i < count; ++i) {
      uint32_t req_tag = lpPropTagArray ? lpPropTagArray->aulPropTag[i] : self->props[i].ulPropTag;
      const MapiSPropValue *found = nullptr;
      for (const auto &p : self->props) {
        if (p.ulPropTag == req_tag ||
            ((req_tag & 0xFFFFu) == 0 && (p.ulPropTag >> 16) == (req_tag >> 16))) {
          found = &p;
          break;
        }
      }
      if (!found) {
        if (g_diag) {
          printf("[Diag] MockIMessage::GetProps missing tag=0x%08lx\n", req_tag);
        }
        out[i].ulPropTag = (req_tag & 0xFFFF0000u) | kPtError;
        out[i].Value.err = kMapiENotFound;
        missing = true;
        continue;
      }
      out[i] = *found;
      uint16_t pt = static_cast<uint16_t>(found->ulPropTag & 0xFFFFu);
      if (pt == kPtString8 && found->Value.lpszA) {
        size_t len = strlen(found->Value.lpszA) + 1;
        char *copy = nullptr;
        if (SUCCEEDED(g_mapi_alloc_more(static_cast<ULONG>(len), out, reinterpret_cast<void **>(&copy))) && copy) {
          memcpy(copy, found->Value.lpszA, len);
          out[i].Value.lpszA = copy;
        }
      } else if (pt == kPtUnicode && found->Value.lpszW) {
        size_t bytes = (wcslen(found->Value.lpszW) + 1) * sizeof(wchar_t);
        wchar_t *copy = nullptr;
        if (SUCCEEDED(g_mapi_alloc_more(static_cast<ULONG>(bytes), out, reinterpret_cast<void **>(&copy))) && copy) {
          memcpy(copy, found->Value.lpszW, bytes);
          out[i].Value.lpszW = copy;
        }
      } else if (pt == kPtBinary && found->Value.bin.cb && found->Value.bin.lpb) {
        BYTE *copy = nullptr;
        if (SUCCEEDED(g_mapi_alloc_more(found->Value.bin.cb, out, reinterpret_cast<void **>(&copy))) && copy) {
          memcpy(copy, found->Value.bin.lpb, found->Value.bin.cb);
          out[i].Value.bin.lpb = copy;
        }
      }
    }

    *lpcValues = count;
    *lppPropArray = out;
    return missing ? kMapiWErrorsReturned : S_OK;
  }

  static HRESULT STDMETHODCALLTYPE GetPropList(MockIMessage *self, ULONG, MapiSPropTagArray **lppPropArray) {
    if (!lppPropArray) return E_INVALIDARG;
    *lppPropArray = nullptr;
    if (!g_mapi_alloc) return E_FAIL;
    ULONG cnt = static_cast<ULONG>(self->props.size());
    ULONG sz = sizeof(ULONG) + std::max<ULONG>(1, cnt) * sizeof(ULONG);
    MapiSPropTagArray *arr = nullptr;
    if (FAILED(g_mapi_alloc(sz, reinterpret_cast<void **>(&arr))) || !arr) return E_OUTOFMEMORY;
    arr->cValues = cnt;
    for (ULONG i = 0; i < cnt; ++i) arr->aulPropTag[i] = self->props[i].ulPropTag;
    *lppPropArray = arr;
    return S_OK;
  }

  static HRESULT STDMETHODCALLTYPE OpenProperty(MockIMessage *self, ULONG ulPropTag, const IID *lpiid,
                                                ULONG, ULONG, LPUNKNOWN *lppUnk) {
    if (!lppUnk) return E_INVALIDARG;
    *lppUnk = nullptr;
    if (!lpiid || !IsEqualGUID(*lpiid, IID_IStream)) return E_NOINTERFACE;
    for (const auto &p : self->props) {
      if (p.ulPropTag == ulPropTag) {
        uint16_t pt = static_cast<uint16_t>(p.ulPropTag & 0xFFFFu);
        if (pt == kPtBinary) {
          *lppUnk = SHCreateMemStream(p.Value.bin.lpb, p.Value.bin.cb);
          return *lppUnk ? S_OK : E_OUTOFMEMORY;
        } else if (pt == kPtUnicode && p.Value.lpszW) {
          ULONG bytes = static_cast<ULONG>(wcslen(p.Value.lpszW) * sizeof(wchar_t));
          *lppUnk = SHCreateMemStream(reinterpret_cast<const BYTE *>(p.Value.lpszW), bytes);
          return *lppUnk ? S_OK : E_OUTOFMEMORY;
        } else if (pt == kPtString8 && p.Value.lpszA) {
          ULONG bytes = static_cast<ULONG>(strlen(p.Value.lpszA));
          *lppUnk = SHCreateMemStream(reinterpret_cast<const BYTE *>(p.Value.lpszA), bytes);
          return *lppUnk ? S_OK : E_OUTOFMEMORY;
        }
      }
    }
    if (g_diag) {
      printf("[Diag] MockIMessage::OpenProperty missing tag=0x%08lx\n", ulPropTag);
    }
    return kMapiENotFound;
  }

  static HRESULT STDMETHODCALLTYPE SetProps(MockIMessage *, ULONG, MapiSPropValue *, void **lppProblems) {
    if (lppProblems) *lppProblems = nullptr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE DeleteProps(MockIMessage *, MapiSPropTagArray *, void **lppProblems) {
    if (lppProblems) *lppProblems = nullptr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE CopyTo(MockIMessage *, ULONG, const IID *, MapiSPropTagArray *, ULONG_PTR, void *,
                                          const IID *, LPVOID, ULONG, void **lppProblems) {
    if (lppProblems) *lppProblems = nullptr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE CopyProps(MockIMessage *, MapiSPropTagArray *, ULONG_PTR, void *, const IID *, LPVOID,
                                             ULONG, void **lppProblems) {
    if (lppProblems) *lppProblems = nullptr;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE GetNamesFromIDs(MockIMessage *, MapiSPropTagArray **, LPGUID, ULONG, ULONG *cNames,
                                                   void ***pppNames) {
    if (cNames) *cNames = 0;
    if (pppNames) *pppNames = nullptr;
    return kMapiENotFound;
  }
  static HRESULT STDMETHODCALLTYPE GetIDsFromNames(MockIMessage *, ULONG, void **, ULONG, MapiSPropTagArray **ppTags) {
    if (ppTags) *ppTags = nullptr;
    return kMapiENotFound;
  }
  static HRESULT STDMETHODCALLTYPE GetAttachmentTable(MockIMessage *self, ULONG, void **lppTable) {
    if (!lppTable) return E_INVALIDARG;
    self->attach_table.cursor = 0;
    MockIMAPITable::AddRef(&self->attach_table);
    *lppTable = &self->attach_table;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE OpenAttach(MockIMessage *, ULONG, const IID *, ULONG, void **lppAttach) {
    if (lppAttach) *lppAttach = nullptr;
    return kMapiENotFound;
  }
  static HRESULT STDMETHODCALLTYPE CreateAttach(MockIMessage *, const IID *, ULONG, ULONG *, void **lppAttach) {
    if (lppAttach) *lppAttach = nullptr;
    return E_NOTIMPL;
  }
  static HRESULT STDMETHODCALLTYPE DeleteAttach(MockIMessage *, ULONG, ULONG_PTR, void *, ULONG) {
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE GetRecipientTable(MockIMessage *self, ULONG, void **lppTable) {
    if (!lppTable) return E_INVALIDARG;
    self->recip_table.cursor = 0;
    MockIMAPITable::AddRef(&self->recip_table);
    *lppTable = &self->recip_table;
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE ModifyRecipients(MockIMessage *, ULONG, MapiAdrList *) {
    return S_OK;
  }
  static HRESULT STDMETHODCALLTYPE SubmitMessage(MockIMessage *, ULONG) { return S_OK; }
  static HRESULT STDMETHODCALLTYPE SetReadFlag(MockIMessage *, ULONG) { return S_OK; }

  static const Vtbl *GetVtbl() {
    static Vtbl vt = {};
    if (!vt.methods[0]) {
      vt.methods[0]  = reinterpret_cast<void *>(&QueryInterface);
      vt.methods[1]  = reinterpret_cast<void *>(&AddRef);
      vt.methods[2]  = reinterpret_cast<void *>(&Release);
      vt.methods[3]  = reinterpret_cast<void *>(&GetLastError);
      vt.methods[4]  = reinterpret_cast<void *>(&SaveChanges);
      vt.methods[5]  = reinterpret_cast<void *>(&GetProps);
      vt.methods[6]  = reinterpret_cast<void *>(&GetPropList);
      vt.methods[7]  = reinterpret_cast<void *>(&OpenProperty);
      vt.methods[8]  = reinterpret_cast<void *>(&SetProps);
      vt.methods[9]  = reinterpret_cast<void *>(&DeleteProps);
      vt.methods[10] = reinterpret_cast<void *>(&CopyTo);
      vt.methods[11] = reinterpret_cast<void *>(&CopyProps);
      vt.methods[12] = reinterpret_cast<void *>(&GetNamesFromIDs);
      vt.methods[13] = reinterpret_cast<void *>(&GetIDsFromNames);
      vt.methods[14] = reinterpret_cast<void *>(&GetAttachmentTable);
      vt.methods[15] = reinterpret_cast<void *>(&OpenAttach);
      vt.methods[16] = reinterpret_cast<void *>(&CreateAttach);
      vt.methods[17] = reinterpret_cast<void *>(&DeleteAttach);
      vt.methods[18] = reinterpret_cast<void *>(&GetRecipientTable);
      vt.methods[19] = reinterpret_cast<void *>(&ModifyRecipients);
      vt.methods[20] = reinterpret_cast<void *>(&SubmitMessage);
      vt.methods[21] = reinterpret_cast<void *>(&SetReadFlag);
    }
    return &vt;
  }
};

// Minimal IConverterSession COM wrapper (slots match outlmime.dll vtable 0x1800ccc70)
static HRESULT conv_SetEncoding(void *pConv, ULONG et) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG);
  return reinterpret_cast<Fn>(vt[4])(pConv, et);
}

static HRESULT conv_MIMEToMAPI(void *pConv, IStream *pstm, void *pmsg, const char *pszSrcSrv, ULONG ulFlags) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, IStream *, void *, const char *, ULONG);
  return reinterpret_cast<Fn>(vt[6])(pConv, pstm, pmsg, pszSrcSrv, ulFlags);
}

static HRESULT conv_MAPIToMIMEStm(void *pConv, void *pmsg, IStream *pstm, ULONG ulFlags) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, void *, IStream *, ULONG);
  return reinterpret_cast<Fn>(vt[7])(pConv, pmsg, pstm, ulFlags);
}

static HRESULT conv_MIMEToMAPI2(void *pConv, void *pMimeMsg, void *pmsg, const char *pszSrcSrv, ULONG ulFlags) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, void *, void *, const char *, ULONG);
  return reinterpret_cast<Fn>(vt[10])(pConv, pMimeMsg, pmsg, pszSrcSrv, ulFlags);
}

static HRESULT conv_SetTextWrapping(void *pConv, BOOL fWrapText, ULONG ulWrapWidth) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, BOOL, ULONG);
  return reinterpret_cast<Fn>(vt[11])(pConv, fWrapText, ulWrapWidth);
}

static HRESULT conv_SetSaveFormat(void *pConv, ULONG sf) {
  auto **vt = *reinterpret_cast<void ***>(pConv);
  using Fn = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG);
  return reinterpret_cast<Fn>(vt[12])(pConv, sf);
}

struct RealMemIMessage {
  ILockBytes *lb = nullptr;
  IStorage *stg = nullptr;
  IUnknown *msg = nullptr;

  bool create() {
    if (!g_open_imsg_istg || !g_imsg_sess || !g_pmalloc) return false;
    if (FAILED(CreateILockBytesOnHGlobal(nullptr, TRUE, &lb)) || !lb) return false;
    if (FAILED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) || !stg) {
      release();
      return false;
    }
    if (FAILED(g_open_imsg_istg(g_imsg_sess, g_mapi_alloc, g_mapi_alloc_more, g_mapi_free,
                                g_pmalloc, nullptr, stg, nullptr, 0, 0,
                                reinterpret_cast<void **>(&msg))) || !msg) {
      release();
      return false;
    }
    return true;
  }

  void set_prop(const MapiSPropValue &prop) {
    if (!msg) return;
    auto **vt = *reinterpret_cast<void ***>(msg);
    using FnSetProps = HRESULT(STDMETHODCALLTYPE *)(void *, ULONG, MapiSPropValue *, void **);
    MapiSPropValue tmp = prop;
    reinterpret_cast<FnSetProps>(vt[8])(msg, 1, &tmp, nullptr);
  }

  void release() {
    if (msg) { msg->Release(); msg = nullptr; }
    if (stg) { stg->Release(); stg = nullptr; }
    if (lb)  { lb->Release();  lb = nullptr; }
  }
  ~RealMemIMessage() { release(); }
};

static bool init_outlmime(const std::wstring &office_dir) {
  std::wstring mapi_dll = (fs::path(office_dir) / L"MAPI32.DLL").wstring();
  std::wstring outl_dll = (fs::path(office_dir) / L"outlmime.dll").wstring();

  if (!g_quiet) {
    wprintf(L"[*] Office dir   : %ls\n", office_dir.c_str());
    wprintf(L"[*] MAPI32.DLL   : %ls\n", mapi_dll.c_str());
    wprintf(L"[*] outlmime.dll : %ls\n", outl_dll.c_str());
  }

  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  SetDllDirectoryW(office_dir.c_str());

  g_hmapi32 = LoadLibraryExW(mapi_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!g_hmapi32) {
    fprintf(stderr, "[!] LoadLibraryExW(MAPI32.DLL) failed, err=%lu\n", GetLastError());
    return false;
  }

  g_houtlmime = LoadLibraryExW(outl_dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (!g_houtlmime) {
    fprintf(stderr, "[!] LoadLibraryExW(outlmime.dll) failed, err=%lu\n", GetLastError());
    return false;
  }

  // Redirect OLMAPI32.dll delay-load inside outlmime.dll (and MAPI32.DLL) to our loaded MAPI32.DLL
  install_module_loader_hooks(g_houtlmime);
  install_module_loader_hooks(g_hmapi32);

  g_mapi_init       = reinterpret_cast<FnMapiInitialize>(GetProcAddress(g_hmapi32, "MAPIInitialize"));
  g_mapi_uninit     = reinterpret_cast<FnMapiUninitialize>(GetProcAddress(g_hmapi32, "MAPIUninitialize"));
  g_sc_init_util    = reinterpret_cast<FnScInitMapiUtil>(GetProcAddress(g_hmapi32, "ScInitMapiUtil"));
  g_override_res    = reinterpret_cast<FnOverrideMapiResPath>(GetProcAddress(g_hmapi32, "OverrideMAPIResourcePath"));
  g_mapi_alloc      = reinterpret_cast<FnMapiAllocateBuffer>(GetProcAddress(g_hmapi32, "MAPIAllocateBuffer"));
  g_mapi_alloc_more = reinterpret_cast<FnMapiAllocateMore>(GetProcAddress(g_hmapi32, "MAPIAllocateMore"));
  g_mapi_free       = reinterpret_cast<FnMapiFreeBuffer>(GetProcAddress(g_hmapi32, "MAPIFreeBuffer"));
  g_free_padrlist   = reinterpret_cast<FnFreePadrlist>(GetProcAddress(g_hmapi32, "FreePadrlist"));
  g_get_malloc      = reinterpret_cast<FnMapiGetDefaultMalloc>(GetProcAddress(g_hmapi32, "MAPIGetDefaultMalloc"));
  g_open_imsg_sess  = reinterpret_cast<FnOpenIMsgSession>(GetProcAddress(g_hmapi32, "OpenIMsgSession"));
  g_close_imsg_sess = reinterpret_cast<FnCloseIMsgSession>(GetProcAddress(g_hmapi32, "CloseIMsgSession"));
  g_open_imsg_istg  = reinterpret_cast<FnOpenIMsgOnIStg>(GetProcAddress(g_hmapi32, "OpenIMsgOnIStg"));

  if (!g_mapi_alloc || !g_mapi_alloc_more || !g_mapi_free) {
    fprintf(stderr, "[!] Failed to resolve MAPI allocator exports\n");
    return false;
  }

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
    // 0x48 = MAPI_NO_COINIT (0x08) | skip HrEnsureMsoInited (0x40)
    MapiInit0 mi = {0, 0x00000048u};
    HRESULT hr = g_mapi_init(&mi);
    if (FAILED(hr) && g_sc_init_util) {
      hr = g_sc_init_util(0);
    }
    if (!g_quiet) {
      printf("[*] MAPI runtime init hr=0x%08lx\n", static_cast<unsigned long>(hr));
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

  g_outl_get_class_obj = reinterpret_cast<FnDllGetClassObject>(GetProcAddress(g_houtlmime, "DllGetClassObject"));
  g_mime_create_msg    = reinterpret_cast<FnMimeOleCreateMessage>(GetProcAddress(g_houtlmime, "MimeOleCreateMessage"));
  g_mime_create_sec    = reinterpret_cast<FnMimeOleCreateSecurity>(GetProcAddress(g_houtlmime, "MimeOleCreateSecurity"));
  g_mime_decode_hdr    = reinterpret_cast<FnMimeOleDecodeHeader>(GetProcAddress(g_houtlmime, "MimeOleDecodeHeader"));
  g_mime_parse_addr_a  = reinterpret_cast<FnMimeOleParseAddrA>(GetProcAddress(g_houtlmime, "MimeOleParseRfc822Address"));
  g_mime_parse_addr_w  = reinterpret_cast<FnMimeOleParseAddrW>(GetProcAddress(g_houtlmime, "MimeOleParseRfc822AddressW"));
  g_decode_attr_seq_ex = reinterpret_cast<FnDecodeAttrSequenceEx>(GetProcAddress(g_houtlmime, "DecodeAttrSequenceEx"));
  g_hr_get_mime_stm    = reinterpret_cast<FnHrGetMimeStreamForMsg>(GetProcAddress(g_houtlmime, "HrGetMIMEStreamForMAPIMsg"));
  g_mime_get_alloc     = reinterpret_cast<FnMimeOleGetAllocator>(GetProcAddress(g_houtlmime, "MimeOleGetAllocator"));
  if (g_mime_get_alloc) {
    g_mime_get_alloc(&g_mime_malloc);
  }

  if (g_outl_get_class_obj) {
    // Register all outlmime.dll COM classes in-process so internal CoCreateInstance calls succeed
    // without requiring HKCR registry entries.
    for (const auto &clsid : kOutlMimeClsids) {
      IClassFactory *cf = nullptr;
      if (SUCCEEDED(g_outl_get_class_obj(clsid, IID_IClassFactory, reinterpret_cast<void **>(&cf))) && cf) {
        DWORD cookie = 0;
        if (SUCCEEDED(CoRegisterClassObject(clsid, cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie))) {
          g_reg_cookies.push_back(cookie);
        }
        cf->Release();
      }
    }

    HRESULT hr = g_outl_get_class_obj(kClsidIConverterSession, IID_IClassFactory,
                                      reinterpret_cast<void **>(&g_conv_factory));
    if (!g_quiet) {
      printf("[*] IConverterSession factory=%p hr=0x%08lx (registered %zu CLSIDs)\n",
             static_cast<void *>(g_conv_factory), static_cast<unsigned long>(hr), g_reg_cookies.size());
    }
  }

  if (!g_quiet) {
    printf("[+] Loaded MAPI32 @ %p, outlmime @ %p\n",
           static_cast<void *>(g_hmapi32), static_cast<void *>(g_houtlmime));
  }
  return g_conv_factory != nullptr || g_mime_create_msg != nullptr;
}

static bool setup_shmem(const char *name) {
  HANDLE map_file = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
  if (!map_file) {
    fprintf(stderr, "[!] OpenFileMappingA(%s) failed, err=%lu\n", name, GetLastError());
    return false;
  }
  g_shm_data = static_cast<unsigned char *>(
      MapViewOfFile(map_file, FILE_MAP_ALL_ACCESS, 0, 0, SHM_SIZE));
  if (!g_shm_data) {
    fprintf(stderr, "[!] MapViewOfFile failed, err=%lu\n", GetLastError());
    CloseHandle(map_file);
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

// Exercise IMimeMessage::Load + body enumeration + IMimeSecurity::DecodeMessage (sub_18003BF60) + Save (sub_1800888C0)
static void exercise_mime_message(const uint8_t *data, uint32_t size, void *pConv, MockIMessage &mock_msg) {
  if (!g_mime_create_msg) return;

  IUnknown *pMsgUnk = nullptr;
  if (FAILED(g_mime_create_msg(nullptr, reinterpret_cast<void **>(&pMsgUnk))) || !pMsgUnk) {
    return;
  }

  auto **vt = *reinterpret_cast<void ***>(pMsgUnk);
  // IMimeMessage inherits IPersistStreamInit -> Load is typically vtable slot 5 or IMimeMessage::Load
  // Let's also feed via IConverterSession::MIMEToMAPI (which internally calls IMimeMessage::Load safely!)
  // and exercise IMimeMessage::Save / GetBody via standard documented slots if queried for IPersistStreamInit.
  IPersistStream *pPersist = nullptr;
  if (SUCCEEDED(pMsgUnk->QueryInterface(IID_IPersistStream, reinterpret_cast<void **>(&pPersist))) && pPersist) {
    IStream *stm = SHCreateMemStream(data, size);
    if (stm) {
      HRESULT hr_load = pPersist->Load(stm);
      if (g_diag) {
        printf("[Diag] IMimeMessage::IPersistStream::Load hr=0x%08lx\n", static_cast<unsigned long>(hr_load));
      }
      if (SUCCEEDED(hr_load)) {
        // Save back out to a memory stream to exercise line wrapping / MIME encoders
        IStream *out_stm = SHCreateMemStream(nullptr, 0);
        if (out_stm) {
          pPersist->Save(out_stm, FALSE);
          out_stm->Release();
        }
        // Also drive MIMEToMAPI2(IMimeMessage*, IMessage*, ...)
        if (pConv) {
          HRESULT hr_m2 = conv_MIMEToMAPI2(pConv, pMsgUnk, &mock_msg, nullptr, 0x2u /* CCSF_SMTP */);
          if (g_diag) {
            printf("[Diag] IConverterSession::MIMEToMAPI2 hr=0x%08lx\n", static_cast<unsigned long>(hr_m2));
          }
        }
      }
      stm->Release();
    }
    pPersist->Release();
  }

  pMsgUnk->Release();
  (void)vt;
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

  const uint8_t *payload = g_sample_buf;
  uint32_t payload_size = sample_size;
  uint32_t explicit_flags = 0;
  bool has_bundle = false;

  if (sample_size >= 8) {
    uint32_t magic = 0;
    memcpy(&magic, g_sample_buf, 4);
    if (magic == OMM_MAGIC) {
      memcpy(&explicit_flags, g_sample_buf + 4, 4);
      payload = g_sample_buf + 8;
      payload_size = sample_size - 8;
      has_bundle = true;
    }
  }

  const uint32_t h = sample_hash32(payload, payload_size);
  RealMemIMessage real_msg;
  const bool has_real_msg = real_msg.create();
  MockIMessage mock_msg;
  void *target_msg = has_real_msg ? static_cast<void *>(real_msg.msg) : static_cast<void *>(&mock_msg);
  if (!has_real_msg) {
    mock_msg.configure_from_sample(payload, payload_size, explicit_flags);
  }

  void *pConv = nullptr;
  if (g_conv_factory) {
    g_conv_factory->CreateInstance(nullptr, kIidIConverterSession, &pConv);
  }

  // 1. IConverterSession::MIMEToMAPI onto a real in-memory OpenIMsgOnIStg IMessage*
  //    (drives sub_1800B54B0 -> sub_1800B5504 -> sub_1800B3E08 -> sub_1800BAA3C,
  //     plus MIME header/address/charset/S-MIME/TNEF/attachment parsing)
  if (pConv && payload_size > 0) {
    static const ULONG kMimeToMapiFlags[] = {
        0x0002u,            // CCSF_SMTP
        0x0002u | 0x0010u,  // CCSF_SMTP | CCSF_INCLUDE_BCC
        0x0002u | 0x0008u,  // CCSF_SMTP | CCSF_8BITHEADER
        0x0002u | 0x0020u,  // CCSF_SMTP | CCSF_USE_RTF
        0x0002u | 0x0400u,  // CCSF_SMTP | CCSF_GLOBAL_MESSAGE
        0x0002u | 0x0004u,  // CCSF_SMTP | CCSF_NO_MSGID
    };
    ULONG flags = has_bundle ? (0x0002u | (explicit_flags & 0xFFFFu))
                             : kMimeToMapiFlags[h % (sizeof(kMimeToMapiFlags) / sizeof(kMimeToMapiFlags[0]))];
    IStream *stm = SHCreateMemStream(payload, payload_size);
    if (stm) {
      HRESULT hr = conv_MIMEToMAPI(pConv, stm, target_msg, nullptr, flags);
      if (g_diag) {
        printf("[Diag] MIMEToMAPI(real=%d, flags=0x%lx) hr=0x%08lx\n",
               has_real_msg ? 1 : 0, flags, static_cast<unsigned long>(hr));
      }
      stm->Release();
    }
  }

  // 2. IMimeMessage IPersistStream::Load/Save + MIMEToMAPI2 (sub_1800B54E0 -> sub_1800BAA3C)
  if (payload_size > 0 && (has_bundle || (h & 3u) == 0u)) {
    exercise_mime_message(payload, payload_size, pConv, mock_msg);
  }

  // 3. Full MIME -> MAPI -> MIME roundtrip via IConverterSession::MAPIToMIMEStm
  //    (drives sub_1800B59B0 -> sub_1800ABE08 [PR_TNEF_CORRELATION_KEY] and
  //     CMimeLineWrapEncoder sub_1800888C0 via body line wrapping & TNEF encapsulation!)
  if (pConv) {
    if (has_real_msg && payload_size > 0 && ((h & 3u) == 0u || has_bundle)) {
      // Inject sample-derived PR_TNEF_CORRELATION_KEY (0x007F0102) onto real IMessage.
      // Null-terminate so outlmime!lstrlenA does not hit a PageHeap guard page
      // (which lstrlenA catches via SEH natively, but TinyInst intercepts first-chance).
      BYTE corr_buf[65];
      ULONG copy_len = std::min<ULONG>(payload_size, 64u);
      memcpy(corr_buf, payload, copy_len);
      corr_buf[copy_len] = 0;
      MapiSPropValue corr = {};
      corr.ulPropTag = kPrTnefCorrelationKey;
      corr.Value.bin.cb = copy_len + 1u;
      corr.Value.bin.lpb = corr_buf;
      real_msg.set_prop(corr);
    }

    IStream *out_stm = SHCreateMemStream(nullptr, 0);
    if (out_stm) {
      static const ULONG kEncodings[] = {0u, 1u, 2u, 3u, 4u}; // IET_BINARY, BASE64, QP, UUENCODE, 7BIT
      static const ULONG kM2MFlags[] = {
          0x0002u,            // CCSF_SMTP
          0x0002u | 0x0010u,  // CCSF_SMTP | CCSF_USE_TNEF (triggers winmail.dat / sub_1800ABE08)
          0x0002u | 0x0020u,  // CCSF_SMTP | CCSF_INCLUDE_BCC
          0x0002u | 0x0008u,  // CCSF_SMTP | CCSF_8BITHEADER
          0x0002u | 0x0040u,  // CCSF_SMTP | CCSF_PLAIN_TEXT_ONLY
          0x0002u | 0x0010u | 0x4000u,
      };
      conv_SetEncoding(pConv, kEncodings[(h >> 4) % 5]);
      conv_SetTextWrapping(pConv, (h & 0x20u) != 0, 32u + ((h >> 8) & 0x7Fu));
      conv_SetSaveFormat(pConv, (h >> 12) & 1u);
      ULONG m2m_flags = kM2MFlags[(h >> 16) % (sizeof(kM2MFlags) / sizeof(kM2MFlags[0]))];
      HRESULT hr = conv_MAPIToMIMEStm(pConv, target_msg, out_stm, m2m_flags);
      if (g_diag) {
        printf("[Diag] MAPIToMIMEStm(real=%d, flags=0x%lx) hr=0x%08lx\n",
               has_real_msg ? 1 : 0, m2m_flags, static_cast<unsigned long>(hr));
      }
      out_stm->Release();
    }
  }

  // 4. HrGetMIMEStreamForMAPIMsg (secondary MAPI -> MIME export entry)
  if (g_hr_get_mime_stm && (has_bundle || (h & 7u) == 1u)) {
    IStream *out_stm = nullptr;
    HRESULT hr = g_hr_get_mime_stm(nullptr, &mock_msg, 0x0002u | 0x0010u, &out_stm);
    if (g_diag) {
      printf("[Diag] HrGetMIMEStreamForMAPIMsg hr=0x%08lx stm=%p\n",
             static_cast<unsigned long>(hr), static_cast<void *>(out_stm));
    }
    if (out_stm) out_stm->Release();
  }

  // 5. Direct lightweight RFC822 address & header decoders
  if (payload_size > 0 && payload_size <= 16384u) {
    std::string tmp_a(reinterpret_cast<const char *>(payload), payload_size);
    if (g_mime_parse_addr_a) {
      MimeOleAddressList list_a = {};
      if (SUCCEEDED(g_mime_parse_addr_a(0xFFFFFFFFu, 0, tmp_a.c_str(), &list_a)) && list_a.prgAdr) {
        if (g_mime_malloc) g_mime_malloc->Free(list_a.prgAdr);
      }
    }
    if (g_mime_parse_addr_w && payload_size >= 2) {
      std::wstring tmp_w(payload_size / 2 + 1, L'\0');
      memcpy(tmp_w.data(), payload, (payload_size / 2) * 2);
      MimeOleAddressList list_w = {};
      if (SUCCEEDED(g_mime_parse_addr_w(0xFFFFFFFFu, tmp_w.c_str(), &list_w)) && list_w.prgAdr) {
        if (g_mime_malloc) g_mime_malloc->Free(list_w.prgAdr);
      }
    }
  }

  // 6. IMimeSecurity instantiation / smoke check on S/MIME samples
  if (g_mime_create_sec && (has_bundle || (h & 15u) == 3u)) {
    IUnknown *pSec = nullptr;
    if (SUCCEEDED(g_mime_create_sec(reinterpret_cast<void **>(&pSec))) && pSec) {
      pSec->Release();
    }
  }

  if (pConv) {
    static_cast<IUnknown *>(pConv)->Release();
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

static bool generate_seeds(const std::wstring &out_dir) {
  std::error_code ec;
  fs::create_directories(out_dir, ec);

  const char *seed1_eml =
      "From: \"Bob Sender\" <bob@example.com>\r\n"
      "To: \"Alice Recipient\" <alice@example.com>, \"Charlie\" <charlie@example.org>\r\n"
      "Cc: \"Dave\" <dave@example.net>\r\n"
      "Subject: =?UTF-8?B?VGVzdCBNSU1FIHNlZWQ=?=\r\n"
      "Message-ID: <seed1@example.com>\r\n"
      "MIME-Version: 1.0\r\n"
      "Content-Type: text/plain; charset=\"utf-8\"; format=flowed\r\n"
      "Content-Transfer-Encoding: quoted-printable\r\n"
      "\r\n"
      "> Quoted line 1 with trailing space =20\r\n"
      "Hello MIME world.=0D=0A\r\n";

  const char *seed2_multipart =
      "From: sender@example.com\r\n"
      "To: rcpt@example.com\r\n"
      "Subject: Multipart TNEF Test\r\n"
      "MIME-Version: 1.0\r\n"
      "Content-Type: multipart/mixed; boundary=\"----=_Part_001\"\r\n"
      "\r\n"
      "------=_Part_001\r\n"
      "Content-Type: text/html; charset=\"us-ascii\"\r\n"
      "Content-Transfer-Encoding: 7bit\r\n"
      "\r\n"
      "<html><body><p>Hello</p></body></html>\r\n"
      "------=_Part_001\r\n"
      "Content-Type: application/ms-tnef; name=\"winmail.dat\"\r\n"
      "Content-Transfer-Encoding: base64\r\n"
      "Content-Disposition: attachment; filename=\"winmail.dat\"\r\n"
      "\r\n"
      "eJ8+Ig==\r\n"
      "------=_Part_001--\r\n";

  const char *seed3_smime =
      "From: smime@example.com\r\n"
      "To: target@example.com\r\n"
      "Subject: S/MIME Test\r\n"
      "MIME-Version: 1.0\r\n"
      "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n"
      "Content-Transfer-Encoding: base64\r\n"
      "\r\n"
      "MIAGCSqGSIb3DQEHAqCAMIACAQExCzAJBgUrDgMCGgUAMIAGCSqGSIb3DQEHAaCAJIAEgg==\r\n";

  write_seed_file(fs::path(out_dir) / L"seed_flowed.eml", seed1_eml, strlen(seed1_eml));
  write_seed_file(fs::path(out_dir) / L"seed_multipart_tnef.eml", seed2_multipart, strlen(seed2_multipart));
  write_seed_file(fs::path(out_dir) / L"seed_smime.eml", seed3_smime, strlen(seed3_smime));

  std::vector<uint8_t> bundle(8 + strlen(seed1_eml));
  uint32_t magic = OMM_MAGIC;
  uint32_t flags = 0x0010u;
  memcpy(bundle.data(), &magic, 4);
  memcpy(bundle.data() + 4, &flags, 4);
  memcpy(bundle.data() + 8, seed1_eml, strlen(seed1_eml));
  write_seed_file(fs::path(out_dir) / L"seed_bundle.omm", bundle.data(), bundle.size());

  if (!g_quiet) {
    wprintf(L"[+] Generated 4 seeds in %ls\n", out_dir.c_str());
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

  if (!init_outlmime(office_dir)) {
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

  for (DWORD cookie : g_reg_cookies) {
    CoRevokeClassObject(cookie);
  }
  g_reg_cookies.clear();
  if (g_conv_factory) {
    g_conv_factory->Release();
    g_conv_factory = nullptr;
  }
  if (g_imsg_sess && g_close_imsg_sess) {
    g_close_imsg_sess(g_imsg_sess);
    g_imsg_sess = nullptr;
  }
  if (g_mapi_uninit) {
    g_mapi_uninit();
  }
  CoUninitialize();
  return rc;
}
