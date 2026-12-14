/*
Copyright 2020 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#define _CRT_SECURE_NO_WARNINGS

#include "common.h"
#include "tinyinstinstrumentation.h"
#include "litecov.h"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

namespace {

std::string SanitizeCrashComponent(const std::string &input, size_t max_len) {
  std::string out;
  out.reserve(input.size() < max_len ? input.size() : max_len);
  for (char ch : input) {
    if (out.size() >= max_len) break;
    if ((ch >= '0' && ch <= '9') ||
        (ch >= 'a' && ch <= 'z') ||
        (ch >= 'A' && ch <= 'Z') ||
        ch == '-' || ch == '_') {
      out.push_back(ch);
    } else {
      out.push_back('_');
    }
  }
  return out;
}

bool IsPoisonPattern32(uint32_t value) {
  switch (value) {
  case 0x41414141u:
  case 0xdeadbeefu:
  case 0xfeeefeeeu:
  case 0xddddddddu:
  case 0xccccccccu:
  case 0xcdcdcdcdu:
  case 0xbaadf00du:
  case 0xababababu:
    return true;
  default:
    return false;
  }
}

std::string ClassifyFaultAddress(void *access_address) {
  uintptr_t addr = (uintptr_t)access_address;
  if (addr == 0) return "null";
  if (addr < 0x10000u) return "near_null";

  if (sizeof(uintptr_t) == 8) {
    uint64_t addr64 = (uint64_t)addr;
    if (addr64 >= 0xffffffffffff0000ULL) return "near_null";
    if (IsPoisonPattern32((uint32_t)addr64) || IsPoisonPattern32((uint32_t)(addr64 >> 32))) {
      return "badptr";
    }
    if (addr64 >= 0x0000800000000000ULL) return "noncanonical";
  } else {
    uint32_t addr32 = (uint32_t)addr;
    if (addr32 >= 0xffff0000u) return "near_null";
    if (IsPoisonPattern32(addr32)) return "badptr";
  }

  return "oob";
}

}  // namespace

void TinyInstInstrumentation::Init(int argc, char **argv) {
  instrumentation = new LiteCov();
  instrumentation->Init(argc, argv);

  persist = GetBinaryOption("-persist", argc, argv, false);
  num_iterations = GetIntOption("-iterations", argc, argv, 1);
}

RunResult TinyInstInstrumentation::Run(int argc, char **argv, uint32_t init_timeout, uint32_t timeout) {
  DebuggerStatus status;
  RunResult ret = OTHER_ERROR;

  if (instrumentation->IsTargetFunctionDefined()) {
    if (cur_iteration == num_iterations) {
      instrumentation->Kill();
      cur_iteration = 0;
    }
  }
  
  // else clear only when the target function is reached
  if (!instrumentation->IsTargetFunctionDefined()) {
    instrumentation->ClearCoverage();
  }

  uint32_t timeout1 = timeout;
  if (instrumentation->IsTargetFunctionDefined()) {
    timeout1 = init_timeout;
  }

  if (instrumentation->IsTargetAlive() && persist) {
    status = instrumentation->Continue(timeout1);
  } else {
    instrumentation->Kill();
    cur_iteration = 0;
    status = instrumentation->Run(argc, argv, timeout1);
  }

  // if target function is defined,
  // we should wait until it is hit
  if (instrumentation->IsTargetFunctionDefined()) {
    for (int retry = 0; retry < 5 && status != DEBUGGER_TARGET_START; ++retry) {
      // try again with a clean process
      WARN("Target function not reached, retrying with a clean process (%d/5)\n", retry + 1);
      instrumentation->Kill();
      cur_iteration = 0;
      status = instrumentation->Run(argc, argv, init_timeout);
    }

    if (status != DEBUGGER_TARGET_START) {
      switch (status) {
      case DEBUGGER_CRASHED:
        FATAL("Process crashed before reaching the target method\n");
        break;
      case DEBUGGER_HANGED:
        FATAL("Process hanged before reaching the target method\n");
        break;
      case DEBUGGER_PROCESS_EXIT:
        FATAL("Process exited before reaching the target method\n");
        break;
      default:
        FATAL("An unknown problem occured before reaching the target method\n");
        break;
      }
    }

    instrumentation->ClearCoverage();

    status = instrumentation->Continue(timeout);
  }

  if (status == DEBUGGER_CRASHED && instrumentation->ConsumeInstrumentationRecovery()) {
    instrumentation->Kill();
    cur_iteration = 0;
    return Run(argc, argv, init_timeout, timeout);
  }

  switch (status) {
  case DEBUGGER_CRASHED:
    ret = CRASH;
    instrumentation->Kill();
    break;
  case DEBUGGER_HANGED:
    ret = HANG;
    instrumentation->Kill();
    break;
  case DEBUGGER_PROCESS_EXIT:
    ret = OK;
    if (instrumentation->IsTargetFunctionDefined()) {
      WARN("Process exit during target function\n");
      ret = HANG;
    }
    break;
  case DEBUGGER_TARGET_END:
    if (instrumentation->IsTargetFunctionDefined()) {
      ret = OK;
      cur_iteration++;
    } else {
      FATAL("Unexpected status received from the debugger\n");
    }
    break;
  default:
    FATAL("Unexpected status received from the debugger\n");
    break;
  }

  return ret;
}

RunResult TinyInstInstrumentation::RunWithCrashAnalysis(int argc, char** argv, uint32_t init_timeout, uint32_t timeout) {
  // clean process when reproducing crashes
  instrumentation->Kill();
  // disable instrumentation when reproducing crashes
  instrumentation->DisableInstrumentation();
  RunResult ret = Run(argc, argv, init_timeout, timeout);
  instrumentation->Kill();
  instrumentation->EnableInstrumentation();
  return ret;
}

void TinyInstInstrumentation::CleanTarget() {
  instrumentation->Kill();
}

bool TinyInstInstrumentation::HasNewCoverage() {
  return instrumentation->HasNewCoverage();
}

void TinyInstInstrumentation::GetCoverage(Coverage &coverage, bool clear_coverage) {
  instrumentation->GetCoverage(coverage, clear_coverage);
}

void TinyInstInstrumentation::ClearCoverage() {
  instrumentation->ClearCoverage();
}

void TinyInstInstrumentation::IgnoreCoverage(Coverage &coverage) {
  instrumentation->IgnoreCoverage(coverage);
}

TinyInstInstrumentation::~TinyInstInstrumentation() {
  instrumentation->Kill();
  delete instrumentation;
}

std::string TinyInstInstrumentation::GetCrashName() {
  LiteCov::Exception exception = instrumentation->GetLastException();
  std::stringstream stream;
  switch (exception.type) {
  case LiteCov::ExceptionType::ACCESS_VIOLATION:
    if (exception.maybe_execute_violation && !exception.maybe_write_violation) {
      stream << "av_exec";
    } else if (exception.maybe_write_violation && !exception.maybe_execute_violation) {
      stream << "av_write";
    } else if (!exception.maybe_write_violation && !exception.maybe_execute_violation) {
      stream << "av_read";
    } else {
      stream << "av";
    }
    break;
  case LiteCov::ExceptionType::ILLEGAL_INSTRUCTION:
    stream << "illegal_insn";
    break;
  case LiteCov::ExceptionType::STACK_OVERFLOW:
    stream << "stack_overflow";
    break;
  default:
    switch (exception.exception_code) {
    case 0xC0000374u:
      stream << "heap_corruption";
      break;
    case 0xC0000409u:
      stream << "stack_overrun";
      break;
    case 0xC0000094u:
      stream << "div_zero";
      break;
    case 0xC0000096u:
      stream << "priv_insn";
      break;
    case 0x40000015u:
      stream << "fatal_exit";
      break;
    default:
      if (exception.exception_code != 0) {
        stream << "other_0x" << std::hex << exception.exception_code << std::dec;
      } else {
        stream << "other";
      }
      break;
    }
    break;
  }

  stream << "_";
  if (!exception.module_name.empty()) {
    stream << SanitizeCrashComponent(exception.module_name, 48)
           << "-0x" << std::hex << exception.module_offset << std::dec;
  } else {
    stream << "unknown-" << SanitizeCrashComponent(AnonymizeAddress(exception.ip), 24);
  }

  if (exception.type == LiteCov::ExceptionType::ACCESS_VIOLATION) {
    stream << "_" << ClassifyFaultAddress(exception.access_address);
  }

  if (exception.has_stack_hash) {
    stream << "_stk"
           << std::hex << std::setw(6) << std::setfill('0')
           << (exception.stack_hash & 0xffffffu)
           << std::dec;
  }

  return stream.str();
}

std::string TinyInstInstrumentation::GetCrashReport() {
  LiteCov::Exception exception = instrumentation->GetLastException();
  std::stringstream stream;

  stream << "Exception Type: ";
  switch (exception.type) {
  case LiteCov::ExceptionType::ACCESS_VIOLATION:
    stream << "ACCESS_VIOLATION";
    if (exception.maybe_execute_violation && !exception.maybe_write_violation) {
      stream << " (EXECUTE)";
    } else if (exception.maybe_write_violation && !exception.maybe_execute_violation) {
      stream << " (WRITE)";
    } else if (!exception.maybe_write_violation && !exception.maybe_execute_violation) {
      stream << " (READ)";
    }
    break;
  case LiteCov::ExceptionType::ILLEGAL_INSTRUCTION:
    stream << "ILLEGAL_INSTRUCTION";
    break;
  case LiteCov::ExceptionType::STACK_OVERFLOW:
    stream << "STACK_OVERFLOW";
    break;
  default:
    stream << "OTHER";
    break;
  }
  if (exception.exception_code != 0) {
    stream << " (0x" << std::hex << exception.exception_code << std::dec << ")";
  }
  stream << "\n";

  stream << "IP: 0x" << std::hex << (uintptr_t)exception.ip << std::dec;
  if (!exception.module_name.empty()) {
    stream << " (" << exception.module_name << "+0x"
           << std::hex << exception.module_offset << std::dec << ")";
  }
  stream << "\n";

  if (exception.type == LiteCov::ExceptionType::ACCESS_VIOLATION) {
    stream << "Access Address: 0x" << std::hex << (uintptr_t)exception.access_address
           << std::dec << " (" << ClassifyFaultAddress(exception.access_address) << ")\n";
  }

  if (exception.has_stack_hash) {
    stream << "Stack Hash: stk"
           << std::hex << std::setw(6) << std::setfill('0')
           << (exception.stack_hash & 0xffffffu)
           << std::dec << "\n";
  }

  if (!exception.registers_summary.empty()) {
    stream << "\nRegisters:\n" << exception.registers_summary << "\n";
  }

  if (!exception.stack_frames.empty()) {
    stream << "\nCall Stack:\n";
    for (const auto &frame : exception.stack_frames) {
      stream << "  " << frame << "\n";
    }
  }

  return stream.str();
}

bool TinyInstInstrumentation::NotifyFlakyCrash() {
  return instrumentation ? instrumentation->NotifyFlakyCrash() : false;
}

uint64_t TinyInstInstrumentation::GetReturnValue() {
  return instrumentation->GetTargetReturnValue();
}
