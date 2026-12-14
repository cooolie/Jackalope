#!/usr/bin/env python3
"""
Automated crash triage & deduplication for acexbe_dbf_harness.exe.
Uses the Windows Debug API (zero external dependencies) to capture exact
exception codes and faulting Module+RVA offsets, grouping duplicate crashes.
"""

import argparse
import ctypes
from ctypes import wintypes
import json
import os
import sys
import time
from collections import defaultdict

DEBUG_ONLY_THIS_PROCESS = 0x00000002
CREATE_NO_WINDOW = 0x08000000
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8

EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
EXCEPTION_ACCESS_VIOLATION = 0xC0000005
STATUS_STACK_BUFFER_OVERRUN = 0xC0000409
STATUS_HEAP_CORRUPTION = 0xC0000374

FATAL_FIRST_CHANCE = {
    STATUS_STACK_BUFFER_OVERRUN,
    STATUS_HEAP_CORRUPTION,
}


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [
        ("ExceptionCode", wintypes.DWORD),
        ("ExceptionFlags", wintypes.DWORD),
        ("ExceptionRecord", ctypes.c_void_p),
        ("ExceptionAddress", ctypes.c_void_p),
        ("NumberParameters", wintypes.DWORD),
        ("_pad", wintypes.DWORD),
        ("ExceptionInformation", ctypes.c_uint64 * 15),
    ]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wintypes.DWORD),
    ]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wintypes.HANDLE),
        ("lpBaseOfDll", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wintypes.DWORD),
        ("nDebugInfoSize", wintypes.DWORD),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wintypes.WORD),
    ]


class UNLOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p)]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("lpBaseOfImage", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wintypes.DWORD),
        ("nDebugInfoSize", wintypes.DWORD),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wintypes.WORD),
    ]


class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
        ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO),
        ("LoadDll", LOAD_DLL_DEBUG_INFO),
        ("UnloadDll", UNLOAD_DLL_DEBUG_INFO),
        ("_raw", ctypes.c_byte * 176),
    ]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
        ("_pad", wintypes.DWORD),
        ("u", DEBUG_EVENT_UNION),
    ]


k32 = ctypes.windll.kernel32
k32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]
k32.CreateProcessW.restype = wintypes.BOOL
k32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT), wintypes.DWORD]
k32.WaitForDebugEvent.restype = wintypes.BOOL
k32.ContinueDebugEvent.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
k32.ContinueDebugEvent.restype = wintypes.BOOL
k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD


def handle_to_basename(hfile: int) -> str:
    if not hfile:
        return ""
    buf = ctypes.create_unicode_buffer(512)
    n = k32.GetFinalPathNameByHandleW(hfile, buf, 512, 0)
    if n > 0:
        return os.path.basename(buf.value).upper()
    return ""


def resolve_module_rva(modules: dict, addr: int) -> str:
    best_base = 0
    best_name = None
    for base, name in modules.items():
        if base <= addr and base >= best_base:
            best_base = base
            best_name = name
    if best_name and (addr - best_base) < 0x10000000:
        return f"{best_name}+0x{addr - best_base:x}"
    return f"0x{addr:016x}"


def run_under_debugger(harness: str, sample: str, timeout_s: float, scratch_dir: str | None) -> dict:
    cmd = f'"{harness}" -q'
    if scratch_dir:
        cmd += f' --scratch-dir "{scratch_dir}"'
    cmd += f' -f "{sample}"'

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()

    cmd_buf = ctypes.create_unicode_buffer(cmd)
    ok = k32.CreateProcessW(
        None, cmd_buf, None, None, False,
        DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW,
        None, None, ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        return {"status": "spawn_failed", "sample": sample}

    modules = {}
    crash_info = None
    deadline = time.monotonic() + timeout_s
    ev = DEBUG_EVENT()
    saw_initial_bp = False

    try:
        while True:
            rem_ms = int((deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                k32.TerminateProcess(pi.hProcess, 1)
                return {"status": "timeout", "sample": sample}

            if not k32.WaitForDebugEvent(ctypes.byref(ev), min(rem_ms, 250)):
                continue

            cont_status = DBG_CONTINUE
            code = ev.dwDebugEventCode

            if code == CREATE_PROCESS_DEBUG_EVENT:
                base = ev.u.CreateProcessInfo.lpBaseOfImage or 0
                name = handle_to_basename(ev.u.CreateProcessInfo.hFile) or os.path.basename(harness).upper()
                if base:
                    modules[base] = name
                if ev.u.CreateProcessInfo.hFile:
                    k32.CloseHandle(ev.u.CreateProcessInfo.hFile)
            elif code == LOAD_DLL_DEBUG_EVENT:
                base = ev.u.LoadDll.lpBaseOfDll or 0
                name = handle_to_basename(ev.u.LoadDll.hFile)
                if base and name:
                    modules[base] = name
                if ev.u.LoadDll.hFile:
                    k32.CloseHandle(ev.u.LoadDll.hFile)
            elif code == UNLOAD_DLL_DEBUG_EVENT:
                base = ev.u.UnloadDll.lpBaseOfDll or 0
                modules.pop(base, None)
            elif code == EXCEPTION_DEBUG_EVENT:
                er = ev.u.Exception.ExceptionRecord
                exc = er.ExceptionCode
                first_chance = bool(ev.u.Exception.dwFirstChance)
                addr = er.ExceptionAddress or 0

                if exc == EXCEPTION_BREAKPOINT and not saw_initial_bp:
                    saw_initial_bp = True
                    cont_status = DBG_CONTINUE
                elif not first_chance or exc in FATAL_FIRST_CHANCE:
                    loc = resolve_module_rva(modules, addr)
                    access = ""
                    target = ""
                    if exc == EXCEPTION_ACCESS_VIOLATION and er.NumberParameters >= 2:
                        op_map = {0: "READ", 1: "WRITE", 8: "EXEC"}
                        access = op_map.get(er.ExceptionInformation[0], str(er.ExceptionInformation[0]))
                        target = f"0x{er.ExceptionInformation[1]:016x}"
                    crash_info = {
                        "status": "crash",
                        "sample": sample,
                        "exception_code": f"0x{exc:08X}",
                        "location": loc,
                        "access": access,
                        "target_addr": target,
                        "bucket": f"0x{exc:08X}@{loc}" + (f":{access}" if access else ""),
                    }
                    k32.TerminateProcess(pi.hProcess, 1)
                    k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED)
                    break
                else:
                    cont_status = DBG_EXCEPTION_NOT_HANDLED
            elif code == EXIT_PROCESS_DEBUG_EVENT:
                k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)
                break

            k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont_status)
    finally:
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)

    if crash_info:
        return crash_info
    return {"status": "no_crash", "sample": sample}


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage and deduplicate acexbe_dbf_harness crashes")
    ap.add_argument("--harness", required=True, help="Path to acexbe_dbf_harness.exe")
    ap.add_argument("--crashes-dir", required=True, help="Directory (or single file) of crash samples")
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-sample timeout in seconds")
    ap.add_argument("--scratch-dir", default=None, help="Optional custom scratch dir (e.g. RAMDisk)")
    ap.add_argument("--json-out", default=None, help="Optional JSON report output path")
    args = ap.parse_args()

    if os.path.isfile(args.crashes_dir):
        samples = [args.crashes_dir]
    else:
        samples = [
            os.path.join(args.crashes_dir, fn)
            for fn in sorted(os.listdir(args.crashes_dir))
            if os.path.isfile(os.path.join(args.crashes_dir, fn))
            and not fn.lower().endswith(".txt")
        ]

    if not samples:
        print(f"[!] No crash files found in {args.crashes_dir}")
        return 0

    results = []
    buckets = defaultdict(list)
    for s in samples:
        res = run_under_debugger(args.harness, s, args.timeout, args.scratch_dir)
        results.append(res)
        if res["status"] == "crash":
            buckets[res["bucket"]].append(res)
            print(f"[CRASH] {os.path.basename(s):32s} -> {res['bucket']} (target={res['target_addr']})")
        else:
            print(f"[{res['status'].upper():7s}] {os.path.basename(s)}")

    print(f"\n=== Triage Summary: {len(samples)} samples, {len(buckets)} unique crash buckets ===")
    for bucket, items in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        print(f"  {len(items):3d}x  {bucket}  (e.g. {os.path.basename(items[0]['sample'])})")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({"total": len(samples), "buckets": dict(buckets), "results": results}, f, indent=2)
        print(f"[+] Wrote JSON report to {args.json_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
