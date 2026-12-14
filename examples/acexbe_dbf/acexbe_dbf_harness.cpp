#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <sql.h>
#include <sqlext.h>
#include <psapi.h>

#import "C:\\Program Files\\Microsoft Office\\root\\Office16\\ACEDAO.DLL" \
    no_namespace rename("EOF", "daoEOF")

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

// Bundle magic "AXB1" for multi-file xBase fuzzing (.DBF + .DBT + .MDX + .NDX + .INF)
static constexpr uint32_t AXB_BUNDLE_MAGIC = 0x31425841u; // "AXB1" LE

#pragma pack(push, 1)
struct AxbBundleHeader {
  uint32_t magic;
  uint32_t dbf_size;
  uint32_t dbt_size;
  uint32_t mdx_size;
  uint32_t ndx_size;
  uint32_t inf_size;
};
#pragma pack(pop)

struct ColInfo {
  std::wstring name;
  SQLSMALLINT sql_type;
  SQLULEN col_size;
  bool is_memo;
  bool is_logical;
  bool is_numeric;
  bool is_char;
  bool is_date;
};

static unsigned char *g_shm_data = nullptr;
static bool g_use_shared_memory = false;
static bool g_quiet = false;
static bool g_diag = false;
static bool g_enable_dao = true;
static std::wstring g_custom_scratch_base;
static uint32_t g_iter_count = 0;
static _DBEnginePtr g_dao_engine = nullptr;
static bool g_com_init = false;

static void log_odbc_diag(const char *step, SQLSMALLINT htype, SQLHANDLE handle, SQLRETURN rc) {
  if (!g_diag) return;
  if (SQL_SUCCEEDED(rc)) {
    printf("[Diag] %-15s -> rc=%d (OK)\n", step, static_cast<int>(rc));
    return;
  }
  SQLWCHAR state[16] = {}, msg[512] = {};
  SQLINTEGER native = 0;
  SQLSMALLINT mlen = 0;
  SQLGetDiagRecW(htype, handle, 1, state, &native, msg, 512, &mlen);
  wprintf(L"[Diag] %-15S -> rc=%d state=%ls native=%ld msg=%ls\n",
          step, static_cast<int>(rc), state, native, msg);
}

static uint8_t g_sample_buf[MAX_SAMPLE_SIZE];
static char g_memo_payload[4096];

static SQLHENV g_henv = SQL_NULL_HENV;
static SQLHDBC g_hdbc = SQL_NULL_HDBC;     // Default dBase 5.0 / IV (MDX)
static SQLHDBC g_hdbc_db3 = SQL_NULL_HDBC; // dBase III (DriverId=21, NDX+INF)
static std::wstring g_conn_db5;
static std::wstring g_conn_db3;
static fs::path g_scratch_root;
static fs::path g_scratch_db5;
static fs::path g_scratch_db3;
static fs::path g_scratch_dao_db5;
static fs::path g_scratch_dao_db3;

// Hard 512 KB cap + generous per-iteration I/O op budget on ACEXBE.DLL so B-tree split/cycle loops
// fail cleanly without perturbing normal multi-query ODBC+DAO runs.
static constexpr LONGLONG kMaxXBaseFileBytes = 512LL * 1024LL;
static constexpr uint32_t kMaxFuzzWriteSeekOps = 16384u;
static constexpr uint32_t kMaxFuzzReadOps = 32768u;

static bool g_in_fuzz = false;
static uint32_t g_fuzz_write_seek_ops = 0;
static uint32_t g_fuzz_read_ops = 0;

using FnSetFilePointer   = DWORD(WINAPI *)(HANDLE, LONG, PLONG, DWORD);
using FnSetFilePointerEx = BOOL(WINAPI *)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD);
using FnWriteFile        = BOOL(WINAPI *)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
using FnReadFile         = BOOL(WINAPI *)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);

static FnSetFilePointer   g_orig_SetFilePointer   = nullptr;
static FnSetFilePointerEx g_orig_SetFilePointerEx = nullptr;
static FnWriteFile        g_orig_WriteFile        = nullptr;
static FnReadFile         g_orig_ReadFile         = nullptr;

static DWORD WINAPI HookSetFilePointer(HANDLE hFile, LONG lDist, PLONG lpDistHigh, DWORD dwMoveMethod) {
  if (GetFileType(hFile) == FILE_TYPE_DISK) {
    if (g_in_fuzz && ++g_fuzz_write_seek_ops > kMaxFuzzWriteSeekOps) {
      SetLastError(ERROR_SEEK);
      return INVALID_SET_FILE_POINTER;
    }
    LONGLONG high = lpDistHigh ? static_cast<LONGLONG>(*lpDistHigh) : 0LL;
    LONGLONG dist = (high << 32) | static_cast<uint32_t>(lDist);
    if (dwMoveMethod == FILE_BEGIN && (high < 0 || dist > kMaxXBaseFileBytes)) {
      SetLastError(ERROR_SEEK);
      return INVALID_SET_FILE_POINTER;
    }
    if (dwMoveMethod == FILE_CURRENT || dwMoveMethod == FILE_END) {
      LARGE_INTEGER base = {};
      if (dwMoveMethod == FILE_END) {
        GetFileSizeEx(hFile, &base);
      } else {
        LARGE_INTEGER zero = {};
        if (g_orig_SetFilePointerEx) g_orig_SetFilePointerEx(hFile, zero, &base, FILE_CURRENT);
      }
      if (base.QuadPart + dist > kMaxXBaseFileBytes) {
        SetLastError(ERROR_SEEK);
        return INVALID_SET_FILE_POINTER;
      }
    }
  }
  return g_orig_SetFilePointer(hFile, lDist, lpDistHigh, dwMoveMethod);
}

static BOOL WINAPI HookSetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDist, PLARGE_INTEGER lpNewPos, DWORD dwMoveMethod) {
  if (GetFileType(hFile) == FILE_TYPE_DISK) {
    if (g_in_fuzz && ++g_fuzz_write_seek_ops > kMaxFuzzWriteSeekOps) {
      SetLastError(ERROR_SEEK);
      return FALSE;
    }
    if (dwMoveMethod == FILE_BEGIN && liDist.QuadPart > kMaxXBaseFileBytes) {
      SetLastError(ERROR_SEEK);
      return FALSE;
    }
    if (dwMoveMethod == FILE_CURRENT || dwMoveMethod == FILE_END) {
      LARGE_INTEGER base = {};
      if (dwMoveMethod == FILE_END) {
        GetFileSizeEx(hFile, &base);
      } else {
        LARGE_INTEGER zero = {};
        g_orig_SetFilePointerEx(hFile, zero, &base, FILE_CURRENT);
      }
      if (base.QuadPart + liDist.QuadPart > kMaxXBaseFileBytes) {
        SetLastError(ERROR_SEEK);
        return FALSE;
      }
    }
  }
  return g_orig_SetFilePointerEx(hFile, liDist, lpNewPos, dwMoveMethod);
}

static BOOL WINAPI HookWriteFile(HANDLE hFile, LPCVOID lpBuf, DWORD nBytes, LPDWORD lpWritten, LPOVERLAPPED lpOv) {
  if (GetFileType(hFile) == FILE_TYPE_DISK) {
    if (g_in_fuzz && ++g_fuzz_write_seek_ops > kMaxFuzzWriteSeekOps) {
      if (lpWritten) *lpWritten = 0;
      SetLastError(ERROR_DISK_FULL);
      return FALSE;
    }
    LARGE_INTEGER sz = {};
    if (GetFileSizeEx(hFile, &sz) && (sz.QuadPart + static_cast<LONGLONG>(nBytes) > kMaxXBaseFileBytes)) {
      if (lpWritten) *lpWritten = 0;
      SetLastError(ERROR_DISK_FULL);
      return FALSE;
    }
  }
  return g_orig_WriteFile(hFile, lpBuf, nBytes, lpWritten, lpOv);
}

static BOOL WINAPI HookReadFile(HANDLE hFile, LPVOID lpBuf, DWORD nBytes, LPDWORD lpRead, LPOVERLAPPED lpOv) {
  if (g_in_fuzz && GetFileType(hFile) == FILE_TYPE_DISK) {
    if (++g_fuzz_read_ops > kMaxFuzzReadOps) {
      if (lpRead) *lpRead = 0;
      SetLastError(ERROR_HANDLE_EOF);
      return FALSE;
    }
  }
  return g_orig_ReadFile(hFile, lpBuf, nBytes, lpRead, lpOv);
}

static void install_acexbe_filesize_guard(HMODULE h_acexbe) {
  if (!h_acexbe) return;
  auto *base = reinterpret_cast<uint8_t *>(h_acexbe);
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
      void *replacement = nullptr;
      if (strcmp(ibn->Name, "SetFilePointer") == 0) {
        if (!g_orig_SetFilePointer) g_orig_SetFilePointer = reinterpret_cast<FnSetFilePointer>(thunk->u1.Function);
        replacement = reinterpret_cast<void *>(&HookSetFilePointer);
      } else if (strcmp(ibn->Name, "SetFilePointerEx") == 0) {
        if (!g_orig_SetFilePointerEx) g_orig_SetFilePointerEx = reinterpret_cast<FnSetFilePointerEx>(thunk->u1.Function);
        replacement = reinterpret_cast<void *>(&HookSetFilePointerEx);
      } else if (strcmp(ibn->Name, "WriteFile") == 0) {
        if (!g_orig_WriteFile) g_orig_WriteFile = reinterpret_cast<FnWriteFile>(thunk->u1.Function);
        replacement = reinterpret_cast<void *>(&HookWriteFile);
      } else if (strcmp(ibn->Name, "ReadFile") == 0) {
        if (!g_orig_ReadFile) g_orig_ReadFile = reinterpret_cast<FnReadFile>(thunk->u1.Function);
        replacement = reinterpret_cast<void *>(&HookReadFile);
      }
      if (replacement) {
        DWORD oldp = 0;
        if (VirtualProtect(&thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &oldp)) {
          thunk->u1.Function = reinterpret_cast<ULONG_PTR>(replacement);
          VirtualProtect(&thunk->u1.Function, sizeof(void *), oldp, &oldp);
        }
      }
    }
  }
}

static void cleanup_stale_scratch_dirs(const fs::path &base_dir) {
  std::error_code ec;
  if (!fs::exists(base_dir, ec)) return;
  const DWORD self_pid = GetCurrentProcessId();
  for (const auto &entry : fs::directory_iterator(base_dir, ec)) {
    if (!entry.is_directory(ec)) continue;
    std::wstring name = entry.path().filename().wstring();
    if (name.rfind(L"acexbe_dbf_fuzz_", 0) != 0) continue;
    DWORD pid = static_cast<DWORD>(_wtoi(name.c_str() + 16));
    if (pid == 0 || pid == self_pid) continue;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    bool alive = false;
    if (hp) {
      DWORD code = 0;
      if (GetExitCodeProcess(hp, &code) && code == STILL_ACTIVE) alive = true;
      CloseHandle(hp);
    }
    if (!alive) {
      fs::remove_all(entry.path(), ec);
    }
  }
}

static std::wstring utf8_to_wide(const char *s) {
  if (!s || !*s) return {};
  int len = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
  if (len <= 0) return {};
  std::wstring w(len - 1, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s, -1, w.data(), len);
  return w;
}

// Shield known issue #170 (DBF num_records >= 0x80000000 page-index underflow) and huge scans
static void sanitize_dbf_num_records(uint8_t *dbf_buf, size_t dbf_size) {
  if (dbf_size < 32) return;
  uint32_t nrec = 0;
  memcpy(&nrec, dbf_buf + 4, sizeof(nrec));
  if (nrec > 256u) {
    nrec &= 0xFFu;
    memcpy(dbf_buf + 4, &nrec, sizeof(nrec));
  }
}

static bool write_bytes_file(const fs::path &p, const uint8_t *data, size_t size) {
  HANDLE hf = CreateFileW(p.c_str(), GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE) return false;
  size_t off = 0;
  bool ok = true;
  while (off < size) {
    DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - off, 1u << 20));
    DWORD written = 0;
    if (!WriteFile(hf, data + off, chunk, &written, nullptr) || written == 0) {
      ok = false;
      break;
    }
    off += written;
  }
  CloseHandle(hf);
  return ok;
}

static void clean_scratch_dir(const fs::path &dir) {
  static const wchar_t *kNames[] = {
      L"FTBL.DBF", L"FTBL.DBT", L"FTBL.MDX", L"FIDX.NDX", L"FIDX2.NDX", L"FIDX_NEW.NDX",
      L"FTBL.INF", L"FTBL.LCK", L"_WARMUP.DBF", L"_WARMUP.DBT"
  };
  for (const wchar_t *name : kNames) {
    DeleteFileW((dir / name).c_str());
  }
}

static void clean_scratch_table_files() {
  if (!g_scratch_db5.empty()) clean_scratch_dir(g_scratch_db5);
  if (!g_scratch_db3.empty()) clean_scratch_dir(g_scratch_db3);
  if (!g_scratch_dao_db5.empty()) clean_scratch_dir(g_scratch_dao_db5);
  if (!g_scratch_dao_db3.empty()) clean_scratch_dir(g_scratch_dao_db3);
}

static void create_minimal_dbt(const fs::path &p) {
  uint8_t blk[512] = {};
  // Next available block = 1 (little-endian), block size = 512 at +0x14 (dBase IV)
  blk[0] = 1;
  blk[0x14] = 0x00;
  blk[0x15] = 0x02;
  write_bytes_file(p, blk, sizeof(blk));
}

static bool dbf_needs_memo_file(const uint8_t *buf, size_t size) {
  if (size < 32) return false;
  const uint8_t ver = buf[0];
  if ((ver & 0x80u) != 0 || ver == 0xF5u || ver == 0x30u) return true;
  const size_t max_scan = std::min<size_t>(size, 4096);
  for (size_t off = 32; off + 32 <= max_scan; off += 32) {
    if (buf[off] == 0x0Du) break;
    if (buf[off + 0x0B] == 'M' || buf[off + 0x0B] == 'm') return true;
  }
  return false;
}

static bool setup_shmem(const char *name) {
  HANDLE map_file = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
  if (!map_file) {
    fprintf(stderr, "[!] OpenFileMappingA(%s) failed: %lu\n", name, GetLastError());
    return false;
  }
  g_shm_data = static_cast<unsigned char *>(
      MapViewOfFile(map_file, FILE_MAP_ALL_ACCESS, 0, 0, SHM_SIZE));
  if (!g_shm_data) {
    fprintf(stderr, "[!] MapViewOfFile failed: %lu\n", GetLastError());
    CloseHandle(map_file);
    return false;
  }
  return true;
}

static std::wstring quote_ident(const std::wstring &ident) {
  std::wstring out = L"[";
  for (wchar_t c : ident) {
    if (c != L']' && c != L'[' && c != L'\0') out.push_back(c);
  }
  out.push_back(L']');
  return out;
}

static bool connect_hdbc(SQLHDBC &out_hdbc, const std::wstring &conn_str) {
  for (int attempt = 0; attempt < 5; ++attempt) {
    if (out_hdbc != SQL_NULL_HDBC) {
      SQLDisconnect(out_hdbc);
      SQLFreeHandle(SQL_HANDLE_DBC, out_hdbc);
      out_hdbc = SQL_NULL_HDBC;
    }
    if (!SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_DBC, g_henv, &out_hdbc))) {
      Sleep(50);
      continue;
    }
    SQLWCHAR out_conn[1024] = {};
    SQLSMALLINT out_len = 0;
    SQLRETURN rc = SQLDriverConnectW(out_hdbc, nullptr,
                                     const_cast<SQLWCHAR *>(conn_str.c_str()), SQL_NTS,
                                     out_conn, 1024, &out_len, SQL_DRIVER_NOPROMPT);
    if (SQL_SUCCEEDED(rc)) {
      return true;
    }
    if (attempt == 4) {
      SQLWCHAR state[16] = {}, msg[512] = {};
      SQLINTEGER native = 0;
      SQLSMALLINT mlen = 0;
      SQLGetDiagRecW(SQL_HANDLE_DBC, out_hdbc, 1, state, &native, msg, 512, &mlen);
      fwprintf(stderr, L"[!] SQLDriverConnectW failed (%ls): %ls (%ld) %ls\n",
               conn_str.c_str(), state, native, msg);
    }
    SQLFreeHandle(SQL_HANDLE_DBC, out_hdbc);
    out_hdbc = SQL_NULL_HDBC;
    Sleep(50);
  }
  return false;
}

static bool init_odbc() {
  fs::path base_dir;
  if (!g_custom_scratch_base.empty()) {
    base_dir = fs::path(g_custom_scratch_base);
  } else {
    wchar_t tmp_base[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_base);
    base_dir = fs::path(tmp_base);
  }

  wchar_t sub[64] = {};
  swprintf(sub, 64, L"acexbe_dbf_fuzz_%lu", GetCurrentProcessId());
  cleanup_stale_scratch_dirs(base_dir);
  g_scratch_root = base_dir / sub;
  g_scratch_db5 = g_scratch_root / L"db5";
  g_scratch_db3 = g_scratch_root / L"db3";
  g_scratch_dao_db5 = g_scratch_root / L"dao_db5";
  g_scratch_dao_db3 = g_scratch_root / L"dao_db3";
  std::error_code ec;
  fs::create_directories(g_scratch_db5, ec);
  fs::create_directories(g_scratch_db3, ec);
  fs::create_directories(g_scratch_dao_db5, ec);
  fs::create_directories(g_scratch_dao_db3, ec);

  if (!SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &g_henv))) {
    fprintf(stderr, "[!] SQLAllocHandle(ENV) failed\n");
    return false;
  }
  SQLSetEnvAttr(g_henv, SQL_ATTR_ODBC_VERSION, reinterpret_cast<SQLPOINTER>(SQL_OV_ODBC3), 0);

  g_conn_db5 =
      L"Driver={Microsoft Access dBASE Driver (*.dbf, *.ndx, *.mdx)};DriverId=533;FIL=dBase 5.0;DefaultDir=" +
      g_scratch_db5.wstring() + L";DBQ=" + g_scratch_db5.wstring() + L";Deleted=0;";
  if (!connect_hdbc(g_hdbc, g_conn_db5)) {
    return false;
  }

  g_conn_db3 =
      L"Driver={Microsoft Access dBASE Driver (*.dbf, *.ndx, *.mdx)};DriverId=21;FIL=dBase III;DefaultDir=" +
      g_scratch_db3.wstring() + L";DBQ=" + g_scratch_db3.wstring() + L";Deleted=0;";
  connect_hdbc(g_hdbc_db3, g_conn_db3);

  // Warmup table creation/drop so ACEODBC -> ACECORE -> ACEXBE are loaded prior to fuzz()
  HMODULE h_acexbe = nullptr;
  SQLHSTMT hstmt = SQL_NULL_HSTMT;
  if (SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, g_hdbc, &hstmt))) {
    clean_scratch_table_files();
    SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(L"CREATE TABLE _WARMUP (ID INTEGER, F LOGICAL, M MEMO)"), SQL_NTS);
    SQLCloseCursor(hstmt);
    // Pin ACEXBE.DLL while it is loaded (PIN and UNCHANGED_REFCOUNT are mutually exclusive)
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"ACEXBE.DLL", &h_acexbe);
    SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(L"DROP TABLE _WARMUP"), SQL_NTS);
    SQLCloseCursor(hstmt);
    SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
  }
  clean_scratch_table_files();

  if (h_acexbe ||
      (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"ACEXBE.DLL", &h_acexbe) && h_acexbe)) {
    install_acexbe_filesize_guard(h_acexbe);
    if (!g_quiet) {
      wchar_t mod_path[MAX_PATH] = {};
      GetModuleFileNameW(h_acexbe, mod_path, MAX_PATH);
      wprintf(L"[+] ACEXBE.DLL loaded and pinned at %p (%ls)\n",
              static_cast<void *>(h_acexbe), mod_path);
    }
  } else {
    fprintf(stderr, "[!] Warning: ACEXBE.DLL not yet loaded after warmup\n");
  }

  if (g_enable_dao) {
    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
      g_com_init = true;
    }
    try {
      HRESULT hr = g_dao_engine.CreateInstance(__uuidof(DBEngine));
      if (FAILED(hr)) {
        g_dao_engine = nullptr;
        if (!g_quiet) fprintf(stderr, "[!] Warning: DAO DBEngine CreateInstance failed hr=0x%08lX\n", hr);
      } else if (!g_quiet) {
        printf("[+] ACEDAO DBEngine initialized\n");
      }
    } catch (const _com_error &e) {
      g_dao_engine = nullptr;
      if (!g_quiet) fprintf(stderr, "[!] Warning: DAO init exception hr=0x%08lX\n", e.Error());
    }
  }

  return true;
}

static void shutdown_odbc() {
  clean_scratch_table_files();
  if (g_dao_engine != nullptr) {
    try {
      g_dao_engine.Release();
    } catch (...) {
    }
    g_dao_engine = nullptr;
  }
  if (g_com_init) {
    CoUninitialize();
    g_com_init = false;
  }
  if (g_hdbc_db3 != SQL_NULL_HDBC) {
    SQLDisconnect(g_hdbc_db3);
    SQLFreeHandle(SQL_HANDLE_DBC, g_hdbc_db3);
    g_hdbc_db3 = SQL_NULL_HDBC;
  }
  if (g_hdbc != SQL_NULL_HDBC) {
    SQLDisconnect(g_hdbc);
    SQLFreeHandle(SQL_HANDLE_DBC, g_hdbc);
    g_hdbc = SQL_NULL_HDBC;
  }
  if (g_henv != SQL_NULL_HENV) {
    SQLFreeHandle(SQL_HANDLE_ENV, g_henv);
    g_henv = SQL_NULL_HENV;
  }
  if (!g_scratch_root.empty()) {
    std::error_code ec;
    fs::remove_all(g_scratch_root, ec);
  }
}

static SQLRETURN exec_chunked_memo_update(SQLHSTMT hstmt, const std::wstring &col_name,
                                          const char *payload, size_t payload_len) {
  std::wstring upd = L"UPDATE FTBL SET " + quote_ident(col_name) + L" = ?";
  SQLLEN dae_ind = SQL_LEN_DATA_AT_EXEC(static_cast<SQLLEN>(payload_len));
  SQLPOINTER param_token = reinterpret_cast<SQLPOINTER>(static_cast<uintptr_t>(1));
  SQLBindParameter(hstmt, 1, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_LONGVARCHAR,
                   payload_len, 0, param_token, 0, &dae_ind);

  SQLRETURN rc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(upd.c_str()), SQL_NTS);
  if (rc == SQL_NEED_DATA) {
    SQLPOINTER cur_token = nullptr;
    for (int rounds = 0; rounds < 4 && SQLParamData(hstmt, &cur_token) == SQL_NEED_DATA; ++rounds) {
      // Split payload across 2-3 chunks to exercise cbOffset > 0 staging paths
      size_t off = 0;
      size_t step = std::max<size_t>(1, payload_len / 3);
      bool put_ok = true;
      while (off < payload_len) {
        size_t chunk = std::min<size_t>(step, payload_len - off);
        SQLRETURN prc = SQLPutData(hstmt, const_cast<char *>(payload + off), static_cast<SQLLEN>(chunk));
        if (!SQL_SUCCEEDED(prc)) {
          put_ok = false;
          break;
        }
        off += chunk;
      }
      if (!put_ok) break;
    }
    rc = SQL_SUCCESS;
  }
  SQLCloseCursor(hstmt);
  SQLFreeStmt(hstmt, SQL_RESET_PARAMS);
  return rc;
}

static void exercise_dbf_in_scratch(SQLHDBC &hdbc, const std::wstring &conn_str,
                                    const uint8_t *sample, uint32_t sample_size,
                                    bool has_index) {
  SQLHSTMT hstmt = SQL_NULL_HSTMT;
  if (!SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, hdbc, &hstmt))) return;

  std::vector<ColInfo> cols;
  int first_memo = -1;
  int first_logical = -1;
  int first_char = -1;
  int first_num = -1;

  // 1. Open table & parse DBF/MDX/NDX headers
  SQLRETURN rc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(L"SELECT * FROM FTBL"), SQL_NTS);
  log_odbc_diag("SELECT *", SQL_HANDLE_STMT, hstmt, rc);
  if (SQL_SUCCEEDED(rc)) {
    SQLSMALLINT ncols = 0;
    if (SQL_SUCCEEDED(SQLNumResultCols(hstmt, &ncols)) && ncols > 0) {
      const SQLSMALLINT cap = std::min<SQLSMALLINT>(ncols, 32);
      for (SQLSMALLINT c = 1; c <= cap; ++c) {
        SQLWCHAR cname[128] = {};
        SQLSMALLINT nlen = 0, stype = 0, dec = 0, nullable = 0;
        SQLULEN csize = 0;
        if (SQL_SUCCEEDED(SQLDescribeColW(hstmt, c, cname, 128, &nlen, &stype, &csize, &dec, &nullable))) {
          ColInfo ci;
          ci.name = cname;
          ci.sql_type = stype;
          ci.col_size = csize;
          ci.is_memo = (stype == SQL_LONGVARCHAR || stype == SQL_WLONGVARCHAR);
          ci.is_logical = (stype == SQL_BIT);
          ci.is_numeric = (stype == SQL_INTEGER || stype == SQL_SMALLINT ||
                           stype == SQL_NUMERIC || stype == SQL_DECIMAL ||
                           stype == SQL_DOUBLE || stype == SQL_FLOAT || stype == SQL_REAL);
          ci.is_char = (stype == SQL_CHAR || stype == SQL_VARCHAR ||
                        stype == SQL_WCHAR || stype == SQL_WVARCHAR);
          ci.is_date = (stype == SQL_TYPE_DATE || stype == SQL_DATE || stype == SQL_TYPE_TIMESTAMP);

          int idx = static_cast<int>(cols.size());
          if (ci.is_memo && first_memo < 0) first_memo = idx;
          if (ci.is_logical && first_logical < 0) first_logical = idx;
          if (ci.is_char && first_char < 0) first_char = idx;
          if (ci.is_numeric && first_num < 0) first_num = idx;
          cols.push_back(std::move(ci));
        }
      }

      // Fetch up to 8 rows & read every column
      uint8_t val_buf[512];
      SQLLEN ind = 0;
      for (int r = 0; r < 8; ++r) {
        SQLRETURN frc = SQLFetch(hstmt);
        if (!SQL_SUCCEEDED(frc)) break;
        for (SQLSMALLINT c = 1; c <= cap; ++c) {
          SQLGetData(hstmt, c, SQL_C_CHAR, val_buf, sizeof(val_buf), &ind);
        }
      }
    }
  }
  SQLCloseCursor(hstmt);

  const int first_num_or_char = (first_char >= 0) ? first_char : first_num;
  const uint8_t route_byte = (sample_size > 0) ? sample[sample_size - 1] : 0;

  // 2. Filter / ORDER BY / GROUP BY queries
  if (first_logical >= 0) {
    std::wstring q = L"SELECT * FROM FTBL WHERE " + quote_ident(cols[first_logical].name) + L" = True";
    SQLRETURN qrc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(q.c_str()), SQL_NTS);
    log_odbc_diag("WHERE_LOGIC", SQL_HANDLE_STMT, hstmt, qrc);
    if (SQL_SUCCEEDED(qrc)) {
      for (int r = 0; r < 4 && SQL_SUCCEEDED(SQLFetch(hstmt)); ++r) {}
    }
    SQLCloseCursor(hstmt);
  }
  if (first_num_or_char >= 0 && (g_diag || (route_byte & 1u) == 0u)) {
    std::wstring qcol = quote_ident(cols[first_num_or_char].name);
    std::wstring q = L"SELECT " + qcol + L", COUNT(*) FROM FTBL GROUP BY " + qcol + L" ORDER BY " + qcol;
    SQLRETURN qrc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(q.c_str()), SQL_NTS);
    log_odbc_diag("GROUP_ORDER", SQL_HANDLE_STMT, hstmt, qrc);
    if (SQL_SUCCEEDED(qrc)) {
      for (int r = 0; r < 4 && SQL_SUCCEEDED(SQLFetch(hstmt)); ++r) {}
    }
    SQLCloseCursor(hstmt);
  }

  // 2b. Expanded SQL surface (DISTINCT, TOP/DESC, aggregates, LIKE/BETWEEN, self-JOIN)
  if (first_num_or_char >= 0 && (g_diag || (route_byte & 3u) == 2u)) {
    std::wstring qcol = quote_ident(cols[first_num_or_char].name);
    std::wstring queries[4];
    queries[0] = L"SELECT DISTINCT TOP 5 " + qcol + L" FROM FTBL ORDER BY " + qcol + L" DESC";
    queries[1] = L"SELECT MIN(" + qcol + L"), MAX(" + qcol + L"), COUNT(" + qcol + L") FROM FTBL";
    if (first_char >= 0) {
      std::wstring ccol = quote_ident(cols[first_char].name);
      queries[2] = L"SELECT * FROM FTBL WHERE " + ccol + L" LIKE 'a%' OR " + ccol + L" LIKE 's%'";
    } else {
      queries[2] = L"SELECT * FROM FTBL WHERE " + qcol + L" BETWEEN 0 AND 100";
    }
    queries[3] = L"SELECT a." + qcol + L", b." + qcol + L" FROM FTBL a INNER JOIN FTBL b ON a." + qcol + L" = b." + qcol;
    const char *labels[4] = {"DISTINCT_TOP", "AGGREGATES", "PREDICATE", "SELF_JOIN"};
    for (int qi = 0; qi < 4; ++qi) {
      if (!g_diag && ((route_byte >> 2) & 3u) != static_cast<uint8_t>(qi)) continue;
      SQLRETURN qrc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(queries[qi].c_str()), SQL_NTS);
      log_odbc_diag(labels[qi], SQL_HANDLE_STMT, hstmt, qrc);
      if (SQL_SUCCEEDED(qrc)) {
        for (int r = 0; r < 4 && SQL_SUCCEEDED(SQLFetch(hstmt)); ++r) {}
      }
      SQLCloseCursor(hstmt);
    }
  }

  // Prepare non-empty printable memo payload derived from fuzzer sample
  size_t memo_len = std::min<size_t>(sample_size, 256);
  if (memo_len < 6) {
    memcpy(g_memo_payload, "fuzz_memo_chunk", 15);
    memo_len = 15;
  } else {
    for (size_t i = 0; i < memo_len; ++i) {
      uint8_t b = sample[sample_size - 1 - i];
      g_memo_payload[i] = static_cast<char>(32 + (b % 95));
    }
  }
  g_memo_payload[memo_len] = '\0';

  // 3a. UPDATE Memo column via multi-chunk SQLPutData (covers cbOffset > 0 staging + DBT update)
  if (first_memo >= 0) {
    SQLRETURN urc = exec_chunked_memo_update(hstmt, cols[first_memo].name, g_memo_payload, memo_len);
    log_odbc_diag("UPDATE_MEMO", SQL_HANDLE_STMT, hstmt, urc);
  }

  // 3b. UPDATE regular Char/Numeric column (exercises NDX/MDX key update & page compaction)
  if (first_char >= 0) {
    std::wstring upd = L"UPDATE FTBL SET " + quote_ident(cols[first_char].name) + L" = 's'";
    SQLRETURN urc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(upd.c_str()), SQL_NTS);
    log_odbc_diag("UPDATE_CHAR", SQL_HANDLE_STMT, hstmt, urc);
    SQLCloseCursor(hstmt);
  } else if (first_num >= 0) {
    std::wstring upd = L"UPDATE FTBL SET " + quote_ident(cols[first_num].name) + L" = 2";
    SQLRETURN urc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(upd.c_str()), SQL_NTS);
    log_odbc_diag("UPDATE_NUM", SQL_HANDLE_STMT, hstmt, urc);
    SQLCloseCursor(hstmt);
  }

  // 4. INSERT a new row (covers DBF record insertion, new-block DBT write, NDX/MDX key formatting)
  if (!cols.empty()) {
    std::wstring ins_cols;
    std::wstring ins_vals;
    bool has_bound_memo = false;
    SQLLEN cb_memo = static_cast<SQLLEN>(memo_len);

    for (size_t i = 0; i < cols.size(); ++i) {
      if (i > 0) {
        ins_cols += L", ";
        ins_vals += L", ";
      }
      ins_cols += quote_ident(cols[i].name);
      if (cols[i].is_memo && !has_bound_memo) {
        ins_vals += L"?";
        has_bound_memo = true;
      } else if (cols[i].is_memo) {
        ins_vals += L"'m'";
      } else if (cols[i].is_logical) {
        ins_vals += L"True";
      } else if (cols[i].is_numeric) {
        ins_vals += L"1";
      } else if (cols[i].is_date) {
        ins_vals += L"{d '2026-01-01'}";
      } else {
        ins_vals += L"'ZZZZZZZZZZ'";
      }
    }

    std::wstring ins = L"INSERT INTO FTBL (" + ins_cols + L") VALUES (" + ins_vals + L")";
    if (has_bound_memo) {
      SQLBindParameter(hstmt, 1, SQL_PARAM_INPUT, SQL_C_CHAR, SQL_LONGVARCHAR,
                       memo_len, 0, g_memo_payload, sizeof(g_memo_payload), &cb_memo);
    }
    SQLRETURN irc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(ins.c_str()), SQL_NTS);
    log_odbc_diag("INSERT", SQL_HANDLE_STMT, hstmt, irc);
    SQLCloseCursor(hstmt);
    SQLFreeStmt(hstmt, SQL_RESET_PARAMS);
  }

  // 5. DELETE path (exercised in --diag or 1/4 of fuzz iterations)
  if (!cols.empty() && (g_diag || (route_byte & 3u) == 1u)) {
    std::wstring del_sql = L"DELETE FROM FTBL";
    if (first_num >= 0) {
      del_sql += L" WHERE " + quote_ident(cols[first_num].name) + L" = 1";
    }
    SQLRETURN drc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(del_sql.c_str()), SQL_NTS);
    log_odbc_diag("DELETE", SQL_HANDLE_STMT, hstmt, drc);
    SQLCloseCursor(hstmt);
  }

  // 6. Index DDL (CREATE INDEX / DROP INDEX) - always run when sample has index or in --diag,
  //    or 1/4 of raw-DBF iterations to keep overall throughput high.
  bool run_index_ddl = g_diag || has_index || ((route_byte & 3u) == 0u);
  bool dropped_multi_index = false;
  if (run_index_ddl && !cols.empty()) {
    std::vector<std::wstring> existing_indexes;
    if (SQL_SUCCEEDED(SQLStatisticsW(hstmt, nullptr, 0, nullptr, 0,
                                     const_cast<SQLWCHAR *>(L"FTBL"), SQL_NTS,
                                     SQL_INDEX_ALL, SQL_QUICK))) {
      for (int i = 0; i < 16 && SQL_SUCCEEDED(SQLFetch(hstmt)); ++i) {
        SQLSMALLINT idx_type = 0;
        SQLLEN ind_type = 0;
        SQLGetData(hstmt, 7, SQL_C_SSHORT, &idx_type, sizeof(idx_type), &ind_type);
        if (idx_type == SQL_TABLE_STAT) continue;
        SQLWCHAR iname[128] = {};
        SQLLEN ind_name = 0;
        if (SQL_SUCCEEDED(SQLGetData(hstmt, 6, SQL_C_WCHAR, iname, sizeof(iname), &ind_name)) &&
            ind_name > 0 && iname[0] != L'\0') {
          std::wstring s(iname);
          if (std::find(existing_indexes.begin(), existing_indexes.end(), s) == existing_indexes.end()) {
            existing_indexes.push_back(std::move(s));
          }
        }
      }
    }
    SQLCloseCursor(hstmt);

    if (first_num_or_char >= 0) {
      std::wstring idx_sql = L"CREATE INDEX FIDX_NEW ON FTBL (" + quote_ident(cols[first_num_or_char].name) + L")";
      SQLRETURN crc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(idx_sql.c_str()), SQL_NTS);
      log_odbc_diag("CREATE_INDEX", SQL_HANDLE_STMT, hstmt, crc);
      SQLCloseCursor(hstmt);
    }

    if (!existing_indexes.empty()) {
      std::wstring drop_sql = L"DROP INDEX " + quote_ident(existing_indexes[0]) + L" ON FTBL";
      SQLRETURN drc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(drop_sql.c_str()), SQL_NTS);
      log_odbc_diag("DROP_INDEX", SQL_HANDLE_STMT, hstmt, drc);
      SQLCloseCursor(hstmt);
    }

    // 6b. ALTER TABLE ADD/DROP COLUMN (exercises schema modification paths)
    if (g_diag || (route_byte & 7u) == 7u) {
      SQLRETURN arc = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(L"ALTER TABLE FTBL ADD COLUMN XTRA CHAR(8)"), SQL_NTS);
      log_odbc_diag("ALTER_ADD", SQL_HANDLE_STMT, hstmt, arc);
      SQLCloseCursor(hstmt);
      if (SQL_SUCCEEDED(arc)) {
        SQLRETURN drc2 = SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(L"ALTER TABLE FTBL DROP COLUMN XTRA"), SQL_NTS);
        log_odbc_diag("ALTER_DROP", SQL_HANDLE_STMT, hstmt, drc2);
        SQLCloseCursor(hstmt);
      }
    }
  }

  SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
  ++g_iter_count;
}

static void exercise_dao_cursor(const fs::path &dir, bool is_db3, const uint8_t *sample, uint32_t sample_size) {
  if (!g_enable_dao || g_dao_engine == nullptr) return;
  DatabasePtr db = nullptr;
  RecordsetPtr rs = nullptr;
  try {
    _bstr_t conn = is_db3 ? L"dBase III" : L"dBase 5.0";
    if (g_diag) { printf("[Diag] DAO: OpenDatabase(%ls)\n", static_cast<const wchar_t *>(conn)); fflush(stdout); }
    db = g_dao_engine->OpenDatabase(_bstr_t(dir.c_str()), VARIANT_FALSE, VARIANT_FALSE, conn);
    if (db == nullptr) return;

    // Discover index names from TableDef before opening table-type recordset
    std::wstring first_idx;
    try {
      if (g_diag) { printf("[Diag] DAO: TableDefs[FTBL]\n"); fflush(stdout); }
      auto td = db->TableDefs->Item[_variant_t(L"FTBL")];
      if (td != nullptr && td->Indexes != nullptr && td->Indexes->Count > 0) {
        first_idx = static_cast<const wchar_t *>(td->Indexes->Item[_variant_t(0L)]->Name);
      }
    } catch (const _com_error &) {
    }

    // Open dynaset recordset first (avoids known ACEDAO.DLL+0x48803 crash on dbOpenTable with malformed NDX)
    if (g_diag) { printf("[Diag] DAO: OpenRecordset(SELECT * FROM [FTBL], idx=%ls)\n", first_idx.c_str()); fflush(stdout); }
    rs = db->OpenRecordset(_bstr_t(L"SELECT * FROM [FTBL]"),
                           _variant_t(static_cast<long>(dbOpenDynaset)),
                           _variant_t(0L),
                           _variant_t(static_cast<long>(dbOptimistic)));
    if (rs == nullptr) {
      db->Close();
      return;
    }

    if (g_diag) printf("[Diag] DAO_OPEN        -> OK (idx=%ls)\n", first_idx.c_str());

    // 1. Seek using discovered index
    if (!first_idx.empty()) {
      try {
        rs->Index = _bstr_t(first_idx.c_str());
        rs->Seek(_bstr_t(L">="), _variant_t(L"a"));
        if (g_diag) printf("[Diag] DAO_SEEK        -> OK\n");
      } catch (const _com_error &) {
        try {
          rs->Seek(_bstr_t(L">="), _variant_t(1L));
          if (g_diag) printf("[Diag] DAO_SEEK_NUM    -> OK\n");
        } catch (const _com_error &) {
        }
      }
    }

    // 2. Cursor navigation (MoveFirst / MoveLast / MovePrevious / MoveNext) + field reads
    long fcnt = rs->Fields ? rs->Fields->Count : 0;
    if (fcnt > 32) fcnt = 32;
    try {
      if (!rs->daoEOF) {
        rs->MoveFirst();
        for (int step = 0; step < 4 && !rs->daoEOF; ++step) {
          for (long fi = 0; fi < fcnt; ++fi) {
            try {
              _variant_t v = rs->Fields->Item[_variant_t(fi)]->Value;
              (void)v;
            } catch (const _com_error &) {
            }
          }
          rs->MoveNext();
        }
        rs->MoveLast(0);
        rs->MovePrevious();
      }
    } catch (const _com_error &) {
    }

    // 3. DAO Edit + Update on first row
    try {
      if (!rs->daoEOF) {
        rs->MoveFirst();
        rs->Edit();
        for (long fi = 0; fi < fcnt; ++fi) {
          try {
            auto fld = rs->Fields->Item[_variant_t(fi)];
            short ftype = fld->Type;
            if (ftype == dbText || ftype == dbMemo) {
              fld->Value = _variant_t(L"dao_edit");
            } else if (ftype == dbBoolean) {
              fld->Value = _variant_t(true);
            } else if (ftype == dbLong || ftype == dbInteger || ftype == dbDouble || ftype == dbSingle) {
              fld->Value = _variant_t(42L);
            }
          } catch (const _com_error &) {
          }
        }
        rs->Update(dbUpdateRegular, VARIANT_FALSE);
        if (g_diag) printf("[Diag] DAO_EDIT        -> OK\n");
      }
    } catch (const _com_error &) {
    }

    // 4. DAO AddNew + Update + Delete
    try {
      rs->AddNew();
      for (long fi = 0; fi < fcnt; ++fi) {
        try {
          auto fld = rs->Fields->Item[_variant_t(fi)];
          short ftype = fld->Type;
          if (ftype == dbText || ftype == dbMemo) {
            fld->Value = _variant_t(L"dao_add");
          } else if (ftype == dbBoolean) {
            fld->Value = _variant_t(false);
          } else if (ftype == dbLong || ftype == dbInteger || ftype == dbDouble || ftype == dbSingle) {
            fld->Value = _variant_t(7L);
          }
        } catch (const _com_error &) {
        }
      }
      rs->Update(dbUpdateRegular, VARIANT_FALSE);
      if (g_diag) printf("[Diag] DAO_ADDNEW      -> OK\n");
      rs->MoveLast(0);
      rs->Delete();
      if (g_diag) printf("[Diag] DAO_DELETE      -> OK\n");
    } catch (const _com_error &) {
    }

    rs->Close();
    db->Close();
  } catch (const _com_error &) {
    try { if (rs != nullptr) rs->Close(); } catch (...) {}
    try { if (db != nullptr) db->Close(); } catch (...) {}
  }
  (void)sample;
  (void)sample_size;
}

static LONG WINAPI NoWerUnhandledFilter(EXCEPTION_POINTERS *ep) {
  DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 1u;
  if (g_diag) {
    fprintf(stderr, "[Diag] Unhandled exception 0x%08lX -> fast exit (no WER)\n", code);
    fflush(stderr);
  }
  TerminateProcess(GetCurrentProcess(), code);
  return EXCEPTION_EXECUTE_HANDLER;
}

static DWORD seh_fuzz_filter(DWORD code) {
  switch (code) {
    // Let TinyInst capture genuine memory/security crashes untouched
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_PRIV_INSTRUCTION:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
    case EXCEPTION_STACK_OVERFLOW:
    case 0xC0000374u: // STATUS_HEAP_CORRUPTION
    case 0xC0000409u: // STATUS_STACK_BUFFER_OVERRUN
    case 0x40000015u: // STATUS_FATAL_APP_EXIT
      return EXCEPTION_CONTINUE_SEARCH;
    // Swallow non-crash SEH/C++ exceptions (e.g. 0xC0000095 STATUS_INTEGER_OVERFLOW)
    // so Windows WER never takes over or stalls persistent fuzzing.
    default:
      return EXCEPTION_EXECUTE_HANDLER;
  }
}

static bool materialize_sample_to_dir(const fs::path &dir, const uint8_t *buf, uint32_t sample_size,
                                    bool has_bundle, const AxbBundleHeader &hdr) {
  clean_scratch_dir(dir);
  const fs::path dbf_path = dir / L"FTBL.DBF";
  const fs::path dbt_path = dir / L"FTBL.DBT";
  const fs::path mdx_path = dir / L"FTBL.MDX";
  const fs::path ndx_path = dir / L"FIDX.NDX";
  const fs::path inf_path = dir / L"FTBL.INF";

  if (has_bundle) {
    size_t off = sizeof(AxbBundleHeader);
    auto take_slice = [&](uint32_t sz, const fs::path &dst) -> bool {
      if (sz == 0 || off >= sample_size) return false;
      size_t avail = std::min<size_t>(sz, sample_size - off);
      bool ok = write_bytes_file(dst, buf + off, avail);
      off += avail;
      return ok;
    };

    if (!take_slice(hdr.dbf_size, dbf_path)) return false;
    bool wrote_dbt = take_slice(hdr.dbt_size, dbt_path);
    take_slice(hdr.mdx_size, mdx_path);
    bool wrote_ndx = take_slice(hdr.ndx_size, ndx_path);
    bool wrote_inf = take_slice(hdr.inf_size, inf_path);

    if (!wrote_dbt && dbf_needs_memo_file(buf + sizeof(AxbBundleHeader),
                                          std::min<size_t>(hdr.dbf_size, sample_size - sizeof(AxbBundleHeader)))) {
      create_minimal_dbt(dbt_path);
    }
    if (wrote_ndx && !wrote_inf) {
      static const char kDefaultInf[] = "[dbase]\r\nNDX=FIDX.NDX\r\n";
      write_bytes_file(inf_path, reinterpret_cast<const uint8_t *>(kDefaultInf), sizeof(kDefaultInf) - 1);
    }
    return true;
  }

  if (!write_bytes_file(dbf_path, buf, sample_size)) return false;
  if (dbf_needs_memo_file(buf, sample_size)) {
    create_minimal_dbt(dbt_path);
  }
  return true;
}

static void run_exercise_seh(SQLHDBC *hdbc, const std::wstring *conn_str,
                             const fs::path *odbc_dir, const fs::path *dao_dir, bool is_db3,
                             const uint8_t *sample, uint32_t sample_size,
                             bool has_index) {
  __try {
    // 1. ODBC runs on isolated odbc_dir
    exercise_dbf_in_scratch(*hdbc, *conn_str, sample, sample_size, has_index);
    // 2. DAO runs on its own isolated dao_dir (unmodified copy of the mutated sample)
    const uint8_t route = (sample_size > 0) ? sample[sample_size - 1] : 0;
    if (g_enable_dao && (g_diag || has_index || (route & 1u) == 0u)) {
      exercise_dao_cursor(*dao_dir, is_db3, sample, sample_size);
    }
  } __except (seh_fuzz_filter(GetExceptionCode())) {
    if (g_diag) {
      printf("[Diag] Caught non-crash SEH exception 0x%08lX (suppressed WER)\n", GetExceptionCode());
    }
  }
  (void)odbc_dir;
}

// Exported Jackalope fuzz target function.
extern "C" __declspec(dllexport) __declspec(noinline) void fuzz(const char *arg) {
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

  bool has_bundle = (sample_size >= sizeof(AxbBundleHeader) &&
                     memcmp(g_sample_buf, &AXB_BUNDLE_MAGIC, 4) == 0);
  AxbBundleHeader hdr = {};
  uint8_t dbf_ver = g_sample_buf[0];
  bool wants_db3 = false;
  bool has_index = false;
  if (has_bundle) {
    memcpy(&hdr, g_sample_buf, sizeof(hdr));
    if (hdr.dbf_size == 0 || sizeof(AxbBundleHeader) >= sample_size) return;
    dbf_ver = g_sample_buf[sizeof(AxbBundleHeader)];
    has_index = (hdr.mdx_size > 0 || hdr.ndx_size > 0);
    wants_db3 = (g_hdbc_db3 != SQL_NULL_HDBC) &&
                (hdr.ndx_size > 0 || (hdr.mdx_size == 0 && (dbf_ver == 0x03u || dbf_ver == 0x83u)));
  } else {
    wants_db3 = (g_hdbc_db3 != SQL_NULL_HDBC) && (dbf_ver == 0x03u || dbf_ver == 0x83u);
  }

  const fs::path &odbc_dir = wants_db3 ? g_scratch_db3 : g_scratch_db5;
  const fs::path &dao_dir  = wants_db3 ? g_scratch_dao_db3 : g_scratch_dao_db5;

  if (has_bundle) {
    size_t dbf_avail = std::min<size_t>(hdr.dbf_size, sample_size - sizeof(AxbBundleHeader));
    sanitize_dbf_num_records(g_sample_buf + sizeof(AxbBundleHeader), dbf_avail);
  } else {
    sanitize_dbf_num_records(g_sample_buf, sample_size);
  }

  if (!materialize_sample_to_dir(odbc_dir, g_sample_buf, sample_size, has_bundle, hdr)) return;
  const uint8_t route = (sample_size > 0) ? g_sample_buf[sample_size - 1] : 0;
  const bool run_dao = g_enable_dao && (g_diag || has_index || (route & 1u) == 0u);
  if (run_dao) {
    materialize_sample_to_dir(dao_dir, g_sample_buf, sample_size, has_bundle, hdr);
  }

  g_fuzz_write_seek_ops = 0;
  g_fuzz_read_ops = 0;
  g_in_fuzz = true;
  if (wants_db3) {
    run_exercise_seh(&g_hdbc_db3, &g_conn_db3, &odbc_dir, &dao_dir, true, g_sample_buf, sample_size, has_index);
  } else {
    run_exercise_seh(&g_hdbc, &g_conn_db5, &odbc_dir, &dao_dir, false, g_sample_buf, sample_size, has_index);
  }
  g_in_fuzz = false;
  clean_scratch_dir(odbc_dir);
  if (run_dao) clean_scratch_dir(dao_dir);
}

static std::vector<uint8_t> read_file_vec(const fs::path &p) {
  FILE *fp = _wfopen(p.c_str(), L"rb");
  if (!fp) return {};
  fseek(fp, 0, SEEK_END);
  long sz = ftell(fp);
  fseek(fp, 0, SEEK_SET);
  std::vector<uint8_t> v(sz > 0 ? static_cast<size_t>(sz) : 0);
  if (!v.empty()) fread(v.data(), 1, v.size(), fp);
  fclose(fp);
  return v;
}

static std::vector<uint8_t> pack_axb_bundle(
    const std::vector<uint8_t> &dbf,
    const std::vector<uint8_t> &dbt,
    const std::vector<uint8_t> &mdx,
    const std::vector<uint8_t> &ndx,
    const std::vector<uint8_t> &inf) {
  AxbBundleHeader hdr = {};
  hdr.magic = AXB_BUNDLE_MAGIC;
  hdr.dbf_size = static_cast<uint32_t>(dbf.size());
  hdr.dbt_size = static_cast<uint32_t>(dbt.size());
  hdr.mdx_size = static_cast<uint32_t>(mdx.size());
  hdr.ndx_size = static_cast<uint32_t>(ndx.size());
  hdr.inf_size = static_cast<uint32_t>(inf.size());

  std::vector<uint8_t> out(sizeof(hdr) + dbf.size() + dbt.size() + mdx.size() + ndx.size() + inf.size());
  size_t off = 0;
  memcpy(out.data() + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
  if (!dbf.empty()) { memcpy(out.data() + off, dbf.data(), dbf.size()); off += dbf.size(); }
  if (!dbt.empty()) { memcpy(out.data() + off, dbt.data(), dbt.size()); off += dbt.size(); }
  if (!mdx.empty()) { memcpy(out.data() + off, mdx.data(), mdx.size()); off += mdx.size(); }
  if (!ndx.empty()) { memcpy(out.data() + off, ndx.data(), ndx.size()); off += ndx.size(); }
  if (!inf.empty()) { memcpy(out.data() + off, inf.data(), inf.size()); off += inf.size(); }
  return out;
}

static bool generate_seeds(const fs::path &out_dir) {
  std::error_code ec;
  fs::create_directories(out_dir, ec);

  // Part 1: dBase IV/5.0 table with Integer, Double, Date, Logical, Char, Memo + 2 MDX indexes
  clean_scratch_table_files();
  SQLHSTMT hstmt = SQL_NULL_HSTMT;
  if (!SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, g_hdbc, &hstmt))) return false;

  const wchar_t *stmts[] = {
      L"CREATE TABLE FTBL (ID INTEGER, AMT DOUBLE, DT DATE, FLAG LOGICAL, NAME CHAR(12), MEMO1 MEMO)",
      L"CREATE INDEX IDX_ID ON FTBL (ID)",
      L"CREATE INDEX IDX_NM ON FTBL (NAME)",
      L"INSERT INTO FTBL (ID, AMT, DT, FLAG, NAME, MEMO1) VALUES (1, 12.5, {d '2026-12-14'}, True, 'seed1', 'initial memo content')",
      L"INSERT INTO FTBL (ID, AMT, DT, FLAG, NAME, MEMO1) VALUES (2, 99.75, {d '2026-01-02'}, False, 'seed2', 'second memo block')"
  };
  for (const wchar_t *s : stmts) {
    SQLExecDirectW(hstmt, const_cast<SQLWCHAR *>(s), SQL_NTS);
    SQLCloseCursor(hstmt);
  }
  SQLFreeHandle(SQL_HANDLE_STMT, hstmt);

  auto dbf = read_file_vec(g_scratch_db5 / L"FTBL.DBF");
  auto dbt = read_file_vec(g_scratch_db5 / L"FTBL.DBT");
  auto mdx = read_file_vec(g_scratch_db5 / L"FTBL.MDX");
  if (dbf.empty()) return false;

  // Seed 1: Raw .DBF (clear hasMdxFlag bit 0)
  std::vector<uint8_t> raw_dbf = dbf;
  if (raw_dbf.size() > 0x1Cu) raw_dbf[0x1C] &= static_cast<uint8_t>(~0x01u);
  write_bytes_file(out_dir / L"seed_raw.dbf", raw_dbf.data(), raw_dbf.size());

  // Seed 2: AXB1 Bundle (.DBF + .DBT + .MDX with 2 indexes)
  auto b_mdx = pack_axb_bundle(dbf, dbt, mdx, {}, {});
  write_bytes_file(out_dir / L"seed_bundle_mdx.axb", b_mdx.data(), b_mdx.size());

  // Seed 3: AXB1 Bundle with Logical key expression ("FLAG", type 'L') inside MDX tag page
  if (mdx.size() >= 0x1000) {
    std::vector<uint8_t> mdx_logic = mdx;
    for (size_t i = 0x800; i + 16 < mdx_logic.size(); ++i) {
      if ((i & 0x1FFu) == 0x18u && memcmp(mdx_logic.data() + i, "NAME\0", 5) == 0) {
        size_t page_base = i - 0x18u;
        memset(mdx_logic.data() + i, 0, 220);
        memcpy(mdx_logic.data() + i, "FLAG", 4);
        mdx_logic[page_base + 0x09] = 'L';
        mdx_logic[page_base + 0x0C] = 1;
        mdx_logic[page_base + 0x0D] = 0;
        mdx_logic[page_base + 0x12] = 8;
        mdx_logic[page_base + 0x13] = 0;
        break;
      }
    }
    auto b_logic = pack_axb_bundle(dbf, dbt, mdx_logic, {}, {});
    write_bytes_file(out_dir / L"seed_bundle_logical_mdx.axb", b_logic.data(), b_logic.size());
  }

  // Part 2: dBase III table with NDX + INF (DriverId=21)
  size_t ndx_sz = 0, inf_sz = 0;
  if (g_hdbc_db3 != SQL_NULL_HDBC) {
    clean_scratch_table_files();
    SQLHSTMT hstmt3 = SQL_NULL_HSTMT;
    if (SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, g_hdbc_db3, &hstmt3))) {
      const wchar_t *stmts3[] = {
          L"CREATE TABLE FTBL (A CHAR(20), ID INTEGER, DT DATE, AMT DOUBLE, FLAG LOGICAL, MEMO1 MEMO)",
          L"CREATE INDEX FIDX ON FTBL (A)",
          L"INSERT INTO FTBL (A, ID, DT, AMT, FLAG, MEMO1) VALUES ('alpha', 1, {d '2026-12-14'}, 3.14, True, 'db3 memo 1')",
          L"INSERT INTO FTBL (A, ID, DT, AMT, FLAG, MEMO1) VALUES ('beta', 2, {d '2026-06-01'}, 2.71, False, 'db3 memo 2')"
      };
      for (const wchar_t *s : stmts3) {
        SQLExecDirectW(hstmt3, const_cast<SQLWCHAR *>(s), SQL_NTS);
        SQLCloseCursor(hstmt3);
      }

      auto dbf3 = read_file_vec(g_scratch_db3 / L"FTBL.DBF");
      auto dbt3 = read_file_vec(g_scratch_db3 / L"FTBL.DBT");
      auto ndx3 = read_file_vec(g_scratch_db3 / L"FIDX.NDX");
      auto inf3 = read_file_vec(g_scratch_db3 / L"FTBL.INF");
      ndx_sz = ndx3.size();
      inf_sz = inf3.size();
      if (!dbf3.empty() && !ndx3.empty()) {
        auto b_ndx = pack_axb_bundle(dbf3, dbt3, {}, ndx3, inf3);
        write_bytes_file(out_dir / L"seed_bundle_ndx.axb", b_ndx.data(), b_ndx.size());
      }

      // Seed 5: Plain dBase III (0x03) without Memo
      clean_scratch_dir(g_scratch_db3);
      const wchar_t *stmts_plain[] = {
          L"CREATE TABLE FTBL (A CHAR(16), ID INTEGER, DT DATE, AMT DOUBLE, FLAG LOGICAL)",
          L"INSERT INTO FTBL (A, ID, DT, AMT, FLAG) VALUES ('plain1', 1, {d '2026-12-14'}, 1.5, True)",
          L"INSERT INTO FTBL (A, ID, DT, AMT, FLAG) VALUES ('plain2', 2, {d '2026-12-15'}, 2.5, False)"
      };
      for (const wchar_t *s : stmts_plain) {
        SQLExecDirectW(hstmt3, const_cast<SQLWCHAR *>(s), SQL_NTS);
        SQLCloseCursor(hstmt3);
      }
      SQLFreeHandle(SQL_HANDLE_STMT, hstmt3);

      auto dbf_plain = read_file_vec(g_scratch_db3 / L"FTBL.DBF");
      if (!dbf_plain.empty()) {
        write_bytes_file(out_dir / L"seed_db3_plain.dbf", dbf_plain.data(), dbf_plain.size());
      }

      // Seed 6: dBase III C(255) + NDX + INF (baseline for long NDX expressions)
      clean_scratch_dir(g_scratch_db3);
      SQLHSTMT hstmt4 = SQL_NULL_HSTMT;
      if (SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, g_hdbc_db3, &hstmt4))) {
        const wchar_t *stmts_c255[] = {
            L"CREATE TABLE FTBL (A CHAR(255))",
            L"CREATE INDEX FIDX ON FTBL (A)",
            L"INSERT INTO FTBL (A) VALUES ('AAAA')",
            L"INSERT INTO FTBL (A) VALUES ('BBBB')"
        };
        for (const wchar_t *s : stmts_c255) {
          SQLExecDirectW(hstmt4, const_cast<SQLWCHAR *>(s), SQL_NTS);
          SQLCloseCursor(hstmt4);
        }
        auto dbf_c255 = read_file_vec(g_scratch_db3 / L"FTBL.DBF");
        auto ndx_c255 = read_file_vec(g_scratch_db3 / L"FIDX.NDX");
        auto inf_c255 = read_file_vec(g_scratch_db3 / L"FTBL.INF");
        if (!dbf_c255.empty() && !ndx_c255.empty()) {
          auto b_c255 = pack_axb_bundle(dbf_c255, {}, {}, ndx_c255, inf_c255);
          write_bytes_file(out_dir / L"seed_bundle_ndx_c255.axb", b_c255.data(), b_c255.size());
        }

        // Seed 7: dBase III multi-column + compound NDX expression (A+B)
        clean_scratch_dir(g_scratch_db3);
        const wchar_t *stmts_cmp[] = {
            L"CREATE TABLE FTBL (A CHAR(16), B CHAR(16), ID INTEGER)",
            L"CREATE INDEX FIDX ON FTBL (A)",
            L"INSERT INTO FTBL (A, B, ID) VALUES ('aa', 'bb', 1)",
            L"INSERT INTO FTBL (A, B, ID) VALUES ('cc', 'dd', 2)"
        };
        for (const wchar_t *s : stmts_cmp) {
          SQLExecDirectW(hstmt4, const_cast<SQLWCHAR *>(s), SQL_NTS);
          SQLCloseCursor(hstmt4);
        }
        auto dbf_cmp = read_file_vec(g_scratch_db3 / L"FTBL.DBF");
        auto ndx_cmp = read_file_vec(g_scratch_db3 / L"FIDX.NDX");
        auto inf_cmp = read_file_vec(g_scratch_db3 / L"FTBL.INF");
        if (!dbf_cmp.empty() && ndx_cmp.size() >= 512) {
          memset(ndx_cmp.data() + 0x18, 0, 220);
          memcpy(ndx_cmp.data() + 0x18, "A+B", 3);
          ndx_cmp[0x0C] = 32; ndx_cmp[0x0D] = 0; // key_len = 32
          ndx_cmp[0x12] = 40; ndx_cmp[0x13] = 0; // key_rec_len = 40
          auto b_cmp = pack_axb_bundle(dbf_cmp, {}, {}, ndx_cmp, inf_cmp);
          write_bytes_file(out_dir / L"seed_bundle_ndx_concat.axb", b_cmp.data(), b_cmp.size());
        }
        SQLFreeHandle(SQL_HANDLE_STMT, hstmt4);
      }
    }
  }

  clean_scratch_table_files();
  if (!g_quiet) {
    wprintf(L"[+] Generated seeds in %ls (dbf=%zu, dbt=%zu, mdx=%zu, ndx=%zu, inf=%zu)\n",
            out_dir.c_str(), dbf.size(), dbt.size(), mdx.size(), ndx_sz, inf_sz);
  }
  return true;
}

static void print_usage(const char *prog) {
  printf("Usage:\n");
  printf("  Fuzz mode:       %s [-q] [--diag] [--no-dao] [--scratch-dir <dir>] <-f|-m> <file|shmem>\n", prog);
  printf("  Generate seeds:  %s [--scratch-dir <dir>] --gen-seeds <out_dir>\n", prog);
  printf("  Benchmark:       %s [--scratch-dir <dir>] --bench <N> <sample_file>\n", prog);
}

int main(int argc, char **argv) {
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
  _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
  SetUnhandledExceptionFilter(NoWerUnhandledFilter);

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
    } else if (strcmp(argv[i], "--no-dao") == 0) {
      g_enable_dao = false;
    } else if (strcmp(argv[i], "--scratch-dir") == 0 && i + 1 < argc) {
      g_custom_scratch_base = utf8_to_wide(argv[++i]);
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

  if (!init_odbc()) {
    shutdown_odbc();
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
      shutdown_odbc();
      return 1;
    }
    fuzz(fuzz_arg);
  } else {
    print_usage(argv[0]);
  }

  shutdown_odbc();
  return rc;
}
