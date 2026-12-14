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

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <unordered_set>
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
#include <windows.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

static std::atomic<bool> g_stop_requested{false};
static std::atomic<int> g_interrupt_count{0};

static std::string FormatTimestamp() {
  std::time_t now = std::time(nullptr);
  std::tm tm_now = {};
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  localtime_s(&tm_now, &now);
#else
  localtime_r(&now, &tm_now);
#endif
  char buf[32];
  snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
           tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
           tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);
  return std::string(buf);
}

static std::string FormatDuration(uint64_t total_sec) {
  uint64_t hours = total_sec / 3600;
  uint64_t mins = (total_sec % 3600) / 60;
  uint64_t secs = total_sec % 60;
  char buf[32];
  snprintf(buf, sizeof(buf), "%02llu:%02llu:%02llu",
           (unsigned long long)hours,
           (unsigned long long)mins,
           (unsigned long long)secs);
  return std::string(buf);
}

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
static BOOL WINAPI ConsoleCtrlHandler(DWORD ctrl_type) {
  if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
    int count = g_interrupt_count.fetch_add(1) + 1;
    g_stop_requested.store(true, std::memory_order_relaxed);
    if (count == 1) {
      fprintf(stderr, "\n[%s] Interrupt received, shutting down gracefully (press Ctrl+C again to force exit)...\n",
              FormatTimestamp().c_str());
      fflush(stderr);
      return TRUE;
    }
    _exit(1);
  }
  return FALSE;
}
#else
static void PosixSignalHandler(int) {
  int count = g_interrupt_count.fetch_add(1) + 1;
  g_stop_requested.store(true, std::memory_order_relaxed);
  if (count >= 2) {
    _exit(1);
  }
}
#endif

static void InstallSignalHandlers() {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
#else
  signal(SIGINT, PosixSignalHandler);
  signal(SIGTERM, PosixSignalHandler);
#endif
}

static inline uint64_t GetCurTimeUs() {
  return (uint64_t)std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
}
#include <ctype.h>
#if !defined(WIN32) && !defined(_WIN32) && !defined(__WIN32)
#include <strings.h>
#define _stricmp strcasecmp
#endif
#include "common.h"
#include "sample.h"
#include "fuzzer.h"
#include "sampledelivery.h"
#include "instrumentation.h"
#include "coverage.h"
#include "mutator.h"
#include "thread.h"
#include "directory.h"
#include "client.h"
#include "mersenne.h"

using namespace std;

void Fuzzer::PrintUsage() {
  printf(
    "Usage:\n"
    "  fuzzer -in <input_dir> -out <output_dir> [options] -- <target> [target_args...]\n"
    "  fuzzer -repro <crash_file> [options] -- <target> [target_args...]\n"
    "  fuzzer -start_server <host:port> -out <output_dir> [options]\n"
    "\n"
    "Core options:\n"
    "  -in <dir>                Input corpus directory (or '-' to resume)\n"
    "  -out <dir>               Output directory for samples, crashes, hangs, stats\n"
    "  -resume / -restore       Resume fuzzing from existing state.dat in -out\n"
    "  -overwrite               Allow overwriting an existing -out directory containing state.dat\n"
    "  -repro <file>            Reproduce a single crash sample and print full crash report\n"
    "  -nthreads <n>            Number of fuzzing worker threads (default: 1)\n"
    "  -t <ms>                  Per-execution timeout in ms\n"
    "  -t1 <ms>                 Initial execution timeout in ms (default: -t)\n"
    "  -t_corpus <ms>           Corpus processing timeout in ms (default: -t)\n"
    "  -max_time <sec>          Stop fuzzing gracefully after <sec> seconds\n"
    "  -max_execs <n>           Stop fuzzing gracefully after <n> total executions\n"
    "  -delivery <mode>         Sample delivery: file | shmem (default: file)\n"
    "  -delivery_dir <dir>      Directory for file delivery temp files\n"
    "  -file_extension <ext>    Extension for delivered sample files\n"
    "  -max_sample_size <n>     Maximum sample size in bytes\n"
    "  -save_hangs              Save hanging inputs to <out>/hangs\n"
    "  -crash_retry <n>         Crash reproduction retries (default: 5)\n"
    "  -coverage_retry <n>      Coverage reproduction retries (default: 5)\n"
    "  -minimize_samples        Minimize new corpus samples\n"
    "  -dict <file>             Dictionary file for mutations\n"
    "  -memlimited <size>       Memory limit via Job Object (e.g. 2G, 512M, off)\n"
    "  -dry_run                 Process initial corpus and exit\n"
    "  -quiet                   Suppress per-sample log lines\n"
    "  -h / --help              Show this help message\n"
    "\n"
    "Common TinyInst options:\n"
    "  -instrument_module <m>   Module to instrument (repeatable)\n"
    "  -target_module <m>       Target module for persistent mode\n"
    "  -target_method <fn>      Target exported/symbol function name\n"
    "  -target_offset <hex>     Target function offset in target module\n"
    "  -nargs <n>               Number of target function arguments\n"
    "  -persist / -loop         Enable persistent / in-process loop mode\n"
    "  -iterations <n>          Iterations per target process restart\n"
  );
  exit(0);
}

void Fuzzer::ValidateOptions(int argc, char **argv) {
  static const std::unordered_set<std::string> known_value_options = {
    "-in", "-out", "-delivery_dir", "-nthreads", "-t", "-t1", "-t_corpus",
    "-server", "-start_server", "-server_update_interval", "-coverage_retry",
    "-crash_retry", "-memlimited", "-max_sample_size", "-instrumentation",
    "-delivery", "-file_extension", "-iterations_per_round", "-dict",
    "-grammar", "-test_grammar", "-grammar_mutation_falloff",
    "-grammar_minimization_limit", "-iterations", "-target_env",
    "-target_module", "-target_method", "-target_offset", "-nargs", "-inject_dll",
    "-callconv", "-covtype", "-mem_limit", "-stack_offset",
    "-instrument_module", "-instrument_transitive", "-indirect_instrumentation",
    "-patch_module_entries", "-repro", "-max_time", "-max_execs",
    "-metafile_max_steps", "-metafile_crossover_pct",
    "-xbase_max_steps", "-xbase_crossover_pct", "-nrounds"
  };
  static const std::unordered_set<std::string> known_flag_options = {
    "-h", "--help", "-save_hangs", "-restore", "-resume", "-overwrite",
    "-metafile", "-metafile_only", "-metafile_full_fixup", "-metafile_valid_only",
    "-xbase", "-xbase_only", "-xbase_full_fixup", "-xbase_valid_only",
    "-clean_target_on_coverage", "-minimize_samples", "-keep_samples_in_memory",
    "-quiet", "-adaptive_sched", "-track_ranges", "-dry_run",
    "-incremental_coverage", "-add_all_inputs", "-dump_coverage",
    "-skip_initial_server_sync", "-deterministic_mutations", "-deterministic_only",
    "-mute_child", "-persist", "-loop", "-fast_loop", "-trace_debug_events",
    "-force_dep", "-disable_aslr", "-private_dyld_cache", "-unmap_unused_pages",
    "-unwind_in_process_lookup", "-trace_syscalls", "-cmp_coverage",
    "-instrument_modules_on_load", "-patch_return_addresses",
    "-instrument_cross_module_calls", "-persist_instrumentation_data",
    "-trace_basic_blocks", "-trace_module_entries", "-full_address_map",
    "-page_extend_modules", "-generate_unwind", "-rwx_jit"
  };

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) break;
    if (i > 1 && known_value_options.count(argv[i - 1])) {
      continue;
    }
    if (argv[i][0] == '-' && strcmp(argv[i], "-") != 0) {
      if (!known_value_options.count(argv[i]) && !known_flag_options.count(argv[i])) {
        WARN("Unknown option: %s (use -h for help)\n", argv[i]);
      }
    }
  }
}

void Fuzzer::ParseOptions(int argc, char **argv) {
  ValidateOptions(argc, argv);

  int server_update_interval = GetIntOption("-server_update_interval", argc, argv, 5 * 60);
  server_update_interval_ms = server_update_interval * 1000;

  acceptable_hang_ratio = 0.01;
  acceptable_crash_ratio = 0.02;

  num_threads = 1;

  char *option;

  save_hangs = GetBinaryOption("-save_hangs", argc, argv, false);

  option = GetOption("-repro", argc, argv);
  if (option) {
    this->repro_file = option;
  }

  option = GetOption("-in", argc, argv);
  if (option) {
    this->in_dir = option;
  } else if (repro_file.empty()) {
    printf("Error: missing required option -in <input_dir>\n\n");
    PrintUsage();
  }

  option = GetOption("-out", argc, argv);
  if (option) {
    this->out_dir = option;
  } else if (repro_file.empty()) {
    printf("Error: missing required option -out <output_dir>\n\n");
    PrintUsage();
  }
  
  option = GetOption("-delivery_dir", argc, argv);
  if (!option) {
    delivery_dir = out_dir;
  } else {
    delivery_dir = option;
  }

  num_threads = GetIntOption("-nthreads", argc, argv, 1);

  int target_opt_ind = 0;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) {
      target_opt_ind = i + 1;
      break;
    }
  }

  char *cmd = NULL;
  if (target_opt_ind) {
    target_argc = argc - target_opt_ind;
    target_argv = argv + target_opt_ind;
  } else {
    target_argc = 0;
    target_argv = NULL;
    printf("Error: missing target command after --\n\n");
    PrintUsage();
  }

  timeout = GetIntOption("-t", argc, argv, 0x7FFFFFFF);

  init_timeout = GetIntOption("-t1", argc, argv, timeout);
  
  corpus_timeout = GetIntOption("-t_corpus", argc, argv, timeout);

  if (GetOption("-server", argc, argv)) {
    server = new CoverageClient();
    server->Init(argc, argv);
  } else {
    server = NULL;
  }
  
  should_restore_state = false;
  if((in_dir == "-") ||
     GetBinaryOption("-restore", argc, argv, false) ||
     GetBinaryOption("-resume", argc, argv, false))
  {
    should_restore_state = true;
  }

  clean_target_on_coverage = GetBinaryOption("-clean_target_on_coverage", argc, argv, false);
  coverage_reproduce_retries = GetIntOption("-coverage_retry", argc, argv, DEFAULT_COVERAGE_REPRODUCE_RETRIES);
  crash_reproduce_retries = GetIntOption("-crash_retry", argc, argv, DEFAULT_CRASH_REPRODUCE_RETRIES);

  minimize_samples = GetBinaryOption("-minimize_samples", argc, argv, false);

  mem_limit = DEFAULT_MEM_LIMIT;
  option = GetOption("-memlimited", argc, argv);
  if (option) {
    if (_stricmp(option, "none") == 0 || _stricmp(option, "off") == 0) {
      mem_limit = 0;
    } else {
      char *endptr = NULL;
      unsigned long long val = strtoull(option, &endptr, 10);
      if (endptr == option) {
        FATAL("Invalid -memlimited value: %s\n", option);
      }
      if (*endptr == '\0' || _stricmp(endptr, "m") == 0 || _stricmp(endptr, "mb") == 0) {
        mem_limit = (uint64_t)val * 1024ULL * 1024ULL;
      } else if (_stricmp(endptr, "g") == 0 || _stricmp(endptr, "gb") == 0) {
        mem_limit = (uint64_t)val * 1024ULL * 1024ULL * 1024ULL;
      } else if (_stricmp(endptr, "k") == 0 || _stricmp(endptr, "kb") == 0) {
        mem_limit = (uint64_t)val * 1024ULL;
      } else if (_stricmp(endptr, "b") == 0) {
        mem_limit = (uint64_t)val;
      } else {
        FATAL("Invalid -memlimited suffix: %s\n", option);
      }
    }
  }

  keep_samples_in_memory = GetBinaryOption("-keep_samples_in_memory", argc, argv, true);
  quiet = GetBinaryOption("-quiet", argc, argv, false);
  adaptive_sched = GetBinaryOption("-adaptive_sched", argc, argv, true);

  track_ranges = GetBinaryOption("-track_ranges", argc, argv, false);

  Sample::max_size = (size_t)GetIntOption("-max_sample_size", argc, argv, DEFAULT_MAX_SAMPLE_SIZE);

  dry_run = GetBinaryOption("-dry_run", argc, argv, false);
  
  incremental_coverage = GetBinaryOption("-incremental_coverage", argc, argv, true);
  
  add_all_inputs = GetBinaryOption("-add_all_inputs", argc, argv, false);
  
  dump_coverage = GetBinaryOption("-dump_coverage", argc, argv, false);
  
  skip_initial_server_sync = GetBinaryOption("-skip_initial_server_sync", argc, argv, skip_initial_server_sync);

  overwrite_out = GetBinaryOption("-overwrite", argc, argv, false);
  max_time_sec = (uint64_t)GetIntOption("-max_time", argc, argv, 0);
  max_execs = (uint64_t)GetIntOption("-max_execs", argc, argv, 0);
}

void Fuzzer::SetupDirectories() {
  if (!should_restore_state && !dry_run && !overwrite_out) {
    std::string existing_state = DirJoin(out_dir, "state.dat");
    FILE *fp = fopen(existing_state.c_str(), "rb");
    if (fp) {
      fclose(fp);
      FATAL("Output directory '%s' already contains state.dat. Use -resume to continue or -overwrite to start fresh.\n",
            out_dir.c_str());
    }
  }

  //create output directories
  CreateDirectory(out_dir);
  crash_dir = DirJoin(out_dir, "crashes");
  CreateDirectory(crash_dir);
  hangs_dir = DirJoin(out_dir, "hangs");
  CreateDirectory(hangs_dir);
  sample_dir = DirJoin(out_dir, "samples");
  CreateDirectory(sample_dir);
  stats_file = DirJoin(out_dir, "stats.csv");
}

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
void Fuzzer::SetupJobObject() {
  if (mem_limit == 0) return;

  job_object = CreateJobObjectA(NULL, NULL);
  if (!job_object) {
    WARN("Failed to create job object (error %lu)\n", GetLastError());
    return;
  }

  JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_info;
  ZeroMemory(&job_info, sizeof(job_info));
  job_info.BasicLimitInformation.LimitFlags =
      JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

  if (mem_limit > (uint64_t)SIZE_MAX) {
    WARN("Memory limit exceeds addressable space, clamping to max\n");
    job_info.ProcessMemoryLimit = SIZE_MAX;
  } else {
    job_info.ProcessMemoryLimit = (SIZE_T)mem_limit;
  }

  if (!SetInformationJobObject(job_object, JobObjectExtendedLimitInformation,
                               &job_info, sizeof(job_info))) {
    WARN("Failed to set job object memory limit (error %lu)\n", GetLastError());
    CloseHandle(job_object);
    job_object = NULL;
    return;
  }

  if (!AssignProcessToJobObject(job_object, GetCurrentProcess())) {
    WARN("Failed to assign process to job object (error %lu)\n", GetLastError());
    CloseHandle(job_object);
    job_object = NULL;
    return;
  }

  SAY("Harness memory limit set to %llu MB via Job Object\n",
      (unsigned long long)(mem_limit / (1024ULL * 1024ULL)));
}
#endif

void *StartFuzzThread(void *arg) {
  Fuzzer::ThreadContext *tc = (Fuzzer::ThreadContext*)arg;
  tc->fuzzer->RunFuzzerThread(tc);
  return NULL;
}

Fuzzer::ThreadContext::~ThreadContext() {
  if (sampleDelivery) delete sampleDelivery;
  if (prng) delete prng;
  if (mutator) delete mutator;
  if (instrumentation) delete instrumentation;
  if (target_argv) free(target_argv);
}

void Fuzzer::Run(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) break;
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      PrintUsage();
    }
  }

  if (GetOption("-start_server", argc, argv)) {
    // run the server
    printf("Running as server\n");
    CoverageServer server;
    server.Init(argc, argv);
    server.RunServer();
    return;
  }

  printf("Fuzzer version 1.00\n");
  InstallSignalHandlers();

  samples_pending = 0;
  
  num_crashes = 0;
  num_unique_crashes = 0;
  num_hangs = 0;
  num_samples = 0;
  num_samples_discarded = 0;
  total_execs.store(0, std::memory_order_relaxed);
  coverage_epoch.store(0, std::memory_order_relaxed);
  total_fuzzer_offsets.store(0, std::memory_order_relaxed);
  global_avg_exec_us.store(0, std::memory_order_relaxed);

  ParseOptions(argc, argv);

  if (!repro_file.empty()) {
    RunReproduce(argc, argv);
    return;
  }

  SetupDirectories();

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  SetupJobObject();
#endif

  if(should_restore_state) {
    state = RESTORE_NEEDED;
  } else {
    GetFilesInDirectory(in_dir, input_files);

    if (input_files.size() == 0) {
      WARN("Input directory is empty\n");
    } else {
      SAY("%d input files read\n", (int)input_files.size());
    }
    state = INPUT_SAMPLE_PROCESSING;
  }
  
  last_save_time = GetCurTime();
  start_time_ms = last_save_time;
  last_new_cov_time_ms = start_time_ms;
  last_new_crash_time_ms.store(0, std::memory_order_relaxed);
  active_threads.store(0, std::memory_order_relaxed);
  thread_contexts.clear();
  
  for (int i = 1; i <= num_threads; i++) {
    ThreadContext *tc = CreateThreadContext(argc, argv, i);
    thread_contexts.push_back(tc);
    active_threads.fetch_add(1, std::memory_order_relaxed);
    CreateThread(StartFuzzThread, tc);
  }

  uint64_t last_execs = 0;
  size_t last_reported_offsets = 0;
  
  uint32_t secs_to_sleep = 1;
  
  while (!g_stop_requested.load(std::memory_order_relaxed)) {
    for (int tick = 0; tick < (int)(secs_to_sleep * 5); tick++) {
      if (g_stop_requested.load(std::memory_order_relaxed)) break;
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
      Sleep(200);
#else
      usleep(200000);
#endif
    }
    
    uint64_t now_ms = GetCurTime();
    uint64_t elapsed_sec = (now_ms >= start_time_ms) ? ((now_ms - start_time_ms) / 1000) : 0;
    size_t num_offsets = total_fuzzer_offsets.load(std::memory_order_relaxed);
    if (num_offsets > last_reported_offsets) {
      last_reported_offsets = num_offsets;
      last_new_cov_time_ms = now_ms;
    }
    uint64_t since_cov_sec = (now_ms >= last_new_cov_time_ms) ? ((now_ms - last_new_cov_time_ms) / 1000) : 0;
    uint64_t last_crash_ms = last_new_crash_time_ms.load(std::memory_order_relaxed);
    std::string since_crash_str = (last_crash_ms > 0 && now_ms >= last_crash_ms)
        ? FormatDuration((now_ms - last_crash_ms) / 1000)
        : std::string("none");
    
    uint64_t cur_execs = total_execs.load(std::memory_order_relaxed);
    uint64_t inst_execs_s = (cur_execs >= last_execs) ? ((cur_execs - last_execs) / secs_to_sleep) : 0;
    uint64_t avg_execs_s = (elapsed_sec > 0) ? (cur_execs / elapsed_sec) : inst_execs_s;
    std::string ts = FormatTimestamp();

    printf("\n[%s] Elapsed: %s\n"
           "Total execs: %llu (Execs/s: %llu, avg: %llu)\n"
           "Unique samples: %llu (%llu discarded)\n"
           "Offsets: %zu (last new cov: %s ago)\n"
           "Crashes: %llu (%llu unique, last new: %s)\n"
           "Hangs: %llu\n",
           ts.c_str(), FormatDuration(elapsed_sec).c_str(),
           (unsigned long long)cur_execs, (unsigned long long)inst_execs_s, (unsigned long long)avg_execs_s,
           (unsigned long long)num_samples, (unsigned long long)num_samples_discarded,
           num_offsets, FormatDuration(since_cov_sec).c_str(),
           (unsigned long long)num_crashes, (unsigned long long)num_unique_crashes, since_crash_str.c_str(),
           (unsigned long long)num_hangs);
    fflush(stdout);

    AppendStatsCsv(ts, elapsed_sec, cur_execs, inst_execs_s, avg_execs_s, num_offsets);
    last_execs = cur_execs;
    
    if (state == FUZZING && dry_run) {
      printf("\nDry run done\n");
      g_stop_requested.store(true, std::memory_order_relaxed);
      break;
    }
    if (max_time_sec > 0 && elapsed_sec >= max_time_sec) {
      printf("\n[%s] Reached -max_time (%llu s), stopping...\n", ts.c_str(), (unsigned long long)max_time_sec);
      g_stop_requested.store(true, std::memory_order_relaxed);
      break;
    }
    if (max_execs > 0 && cur_execs >= max_execs) {
      printf("\n[%s] Reached -max_execs (%llu), stopping...\n", ts.c_str(), (unsigned long long)max_execs);
      g_stop_requested.store(true, std::memory_order_relaxed);
      break;
    }
  }

  // wait for worker threads to stop cleanly
  for (int wait_ms = 0; wait_ms < 5000 && active_threads.load(std::memory_order_relaxed) > 0; wait_ms += 50) {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    Sleep(50);
#else
    usleep(50000);
#endif
  }

  if (!thread_contexts.empty() && state == FUZZING) {
    SaveState(thread_contexts[0]);
  }

  uint64_t end_ms = GetCurTime();
  uint64_t total_elapsed_sec = (end_ms >= start_time_ms) ? ((end_ms - start_time_ms) / 1000) : 0;
  size_t final_offsets = total_fuzzer_offsets.load(std::memory_order_relaxed);
  uint64_t final_execs = total_execs.load(std::memory_order_relaxed);
  uint64_t final_avg = (total_elapsed_sec > 0) ? (final_execs / total_elapsed_sec) : final_execs;
  AppendStatsCsv(FormatTimestamp(), total_elapsed_sec, final_execs, 0, final_avg, final_offsets);
  PrintFinalSummary(total_elapsed_sec);
}

void Fuzzer::AppendStatsCsv(const std::string &timestamp, uint64_t elapsed_sec,
                            uint64_t cur_execs, uint64_t inst_execs_s, uint64_t avg_execs_s,
                            size_t num_offsets) {
  if (stats_file.empty()) return;
  output_mutex.Lock();
  bool need_header = true;
  FILE *check_fp = fopen(stats_file.c_str(), "rb");
  if (check_fp) {
    fseek(check_fp, 0, SEEK_END);
    if (ftell(check_fp) > 0) need_header = false;
    fclose(check_fp);
  }
  FILE *fp = fopen(stats_file.c_str(), "ab");
  if (fp) {
    if (need_header) {
      fprintf(fp, "timestamp,elapsed_sec,total_execs,execs_per_sec,avg_execs_per_sec,unique_samples,discarded_samples,offsets,crashes,unique_crashes,hangs\n");
    }
    fprintf(fp, "%s,%llu,%llu,%llu,%llu,%llu,%llu,%zu,%llu,%llu,%llu\n",
            timestamp.c_str(),
            (unsigned long long)elapsed_sec,
            (unsigned long long)cur_execs,
            (unsigned long long)inst_execs_s,
            (unsigned long long)avg_execs_s,
            (unsigned long long)num_samples,
            (unsigned long long)num_samples_discarded,
            num_offsets,
            (unsigned long long)num_crashes,
            (unsigned long long)num_unique_crashes,
            (unsigned long long)num_hangs);
    fclose(fp);
  }
  output_mutex.Unlock();
}

void Fuzzer::PrintFinalSummary(uint64_t elapsed_sec) {
  uint64_t cur_execs = total_execs.load(std::memory_order_relaxed);
  uint64_t avg_execs_s = (elapsed_sec > 0) ? (cur_execs / elapsed_sec) : cur_execs;
  size_t num_offsets = total_fuzzer_offsets.load(std::memory_order_relaxed);
  printf("\n========== Fuzzing Summary ==========\n");
  printf("Elapsed: %s\n", FormatDuration(elapsed_sec).c_str());
  printf("Total execs: %llu (avg %llu execs/s)\n",
         (unsigned long long)cur_execs, (unsigned long long)avg_execs_s);
  printf("Unique samples: %llu (%llu discarded)\n",
         (unsigned long long)num_samples, (unsigned long long)num_samples_discarded);
  printf("Offsets: %zu\n", num_offsets);
  printf("Crashes: %llu (%llu unique)\n",
         (unsigned long long)num_crashes, (unsigned long long)num_unique_crashes);
  printf("Hangs: %llu\n", (unsigned long long)num_hangs);
  crash_mutex.Lock();
  if (!discovered_crashes.empty()) {
    printf("Unique crashes discovered:\n");
    for (const auto &name : discovered_crashes) {
      printf("  - %s\n", name.c_str());
    }
  }
  crash_mutex.Unlock();
  printf("=====================================\n");
  fflush(stdout);
}

void Fuzzer::RunReproduce(int argc, char **argv) {
  Sample sample;
  if (!sample.Load(repro_file.c_str())) {
    FATAL("Error loading repro sample: %s\n", repro_file.c_str());
  }

  if (delivery_dir.empty()) {
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    char tmp_path[MAX_PATH] = {};
    if (GetTempPathA(sizeof(tmp_path), tmp_path) > 0) {
      delivery_dir = tmp_path;
    } else {
      delivery_dir = ".";
    }
#else
    delivery_dir = "/tmp";
#endif
  }

  ThreadContext *tc = CreateThreadContext(argc, argv, 1);
  Sample filtered_sample;
  Sample *to_run = &sample;
  if (OutputFilter(&sample, &filtered_sample, tc)) {
    to_run = &filtered_sample;
  }

  printf("Reproducing sample: %s (%zu bytes)\n", repro_file.c_str(), to_run->size);
  if (!tc->sampleDelivery->DeliverSample(to_run)) {
    FATAL("Failed to deliver repro sample\n");
  }

  RunResult res = tc->instrumentation->RunWithCrashAnalysis(
      tc->target_argc, tc->target_argv, init_timeout, timeout);

  if (res == CRASH) {
    std::string crash_name = tc->instrumentation->GetCrashName();
    if (crash_name.rfind("crash_", 0) != 0) {
      crash_name = "crash_" + crash_name;
    }
    printf("\nResult: CRASH\n");
    printf("Crash Name: %s\n", crash_name.c_str());
    std::string report = tc->instrumentation->GetCrashReport();
    if (!report.empty()) {
      printf("\n%s", report.c_str());
    }
  } else if (res == HANG) {
    printf("\nResult: HANG\n");
  } else {
    printf("\nResult: OK (did not crash)\n");
  }
  fflush(stdout);

  tc->instrumentation->CleanTarget();
  delete tc;
}

void Fuzzer::FlushPendingExecs(ThreadContext *tc, bool force) {
  if (tc->pending_execs && (force || tc->pending_execs >= 64)) {
    total_execs.fetch_add(tc->pending_execs, std::memory_order_relaxed);
    tc->pending_execs = 0;
  }
}

RunResult Fuzzer::RunSampleAndGetCoverage(ThreadContext *tc, Sample *sample, Coverage *coverage, uint32_t init_timeout, uint32_t timeout) {
  // from this point on, the sample could be filtered
  if (OutputFilter(sample, &tc->filtered_sample, tc)) {
    sample = &tc->filtered_sample;
  }

  tc->pending_execs++;
  FlushPendingExecs(tc, false);

  if (!tc->sampleDelivery->DeliverSample(sample)) {
    WARN("Error delivering sample, retrying with a clean target");
    tc->instrumentation->CleanTarget();
    bool delivery_successful = false;
    for (int retry = 0; retry < DELIVERY_RETRY_TIMES; retry++) {
      if (tc->sampleDelivery->DeliverSample(sample)) {
        WARN("Sample delivery completed successfully after %d retries\n", (retry + 1));
        delivery_successful = true;
        break;
      } else {
        WARN("Repeatedly failed to deliver sample, retrying after delay");
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
        Sleep(1000);
#else
        usleep(1000000);
#endif
      }
    }
    if (!delivery_successful) {
      FATAL("Repeatedly failed to deliver sample");
    }
  }

  RunResult result = tc->instrumentation->Run(tc->target_argc, tc->target_argv, init_timeout, timeout);
  tc->instrumentation->GetCoverage(*coverage, true);

  // save crashes and hangs immediately when they are detected
  if (result == CRASH) {
    string crash_desc = tc->instrumentation->GetCrashName();
    bool is_flaky = false;
    
    if (crash_reproduce_retries > 0) {
        if (TryReproduceCrash(tc, sample, init_timeout, timeout) == CRASH) {
            // get a hopefully better name
            crash_desc = tc->instrumentation->GetCrashName();
        } else {
            is_flaky = true;
        }
    }

    if (is_flaky) {
      if (tc->instrumentation->NotifyFlakyCrash()) {
        tc->instrumentation->CleanTarget();
        return OK;
      }
      crash_desc = "crash_flaky_" + crash_desc;
    } else if (crash_desc.rfind("crash_", 0) != 0) {
      crash_desc = "crash_" + crash_desc;
    }
    
    bool should_save_crash = false;
    bool is_new_unique_crash = false;
    uint64_t unique_crash_idx = 0;
    int duplicates = 0;
    
    crash_mutex.Lock();
    num_crashes++;

    auto crash_it = unique_crashes.find(crash_desc);
    if(crash_it == unique_crashes.end()) {
      should_save_crash = true;
      is_new_unique_crash = true;
      duplicates = 1;
      unique_crashes[crash_desc] = 1;
      num_unique_crashes++;
      unique_crash_idx = num_unique_crashes;
      discovered_crashes.push_back(crash_desc);
      last_new_crash_time_ms.store(GetCurTime(), std::memory_order_relaxed);
    } else {
      if(crash_it->second < MAX_IDENTICAL_CRASHES) {
        should_save_crash = true;
        crash_it->second++;
        duplicates = crash_it->second;
      }
    }
    crash_mutex.Unlock();

    if(should_save_crash) {
      string crash_filename = crash_desc + "_" + std::to_string(duplicates);
      string crash_report = tc->instrumentation->GetCrashReport();
      string ts = FormatTimestamp();
      
      output_mutex.Lock();
      string outfile = DirJoin(crash_dir, crash_filename);
      sample->Save(outfile.c_str());
      if (!crash_report.empty()) {
        string report_file = outfile + ".txt";
        FILE *rfp = fopen(report_file.c_str(), "wb");
        if (rfp) {
          fprintf(rfp, "Timestamp: %s\nCrash Name: %s\nFlaky: %s\nSample Size: %zu bytes\n\n%s",
                  ts.c_str(), crash_filename.c_str(), is_flaky ? "yes" : "no",
                  sample->size, crash_report.c_str());
          fclose(rfp);
        }
      }
      if (is_new_unique_crash) {
        printf("\n[%s] [NEW CRASH #%llu] %s (size=%zu)\n",
               ts.c_str(), (unsigned long long)unique_crash_idx,
               crash_filename.c_str(), sample->size);
        fflush(stdout);
      }
      output_mutex.Unlock();

      if (server) {
        server_mutex.Lock();
        server->ReportCrash(sample, crash_desc);
        server_mutex.Unlock();
      }
    }
  }

  if (result == HANG) {
    output_mutex.Lock();
    if (save_hangs) {
      string outfile = DirJoin(hangs_dir, string("hang_") + std::to_string(num_hangs));
      sample->Save(outfile.c_str());
    }
    num_hangs++;
    output_mutex.Unlock();
  }

  return result;
}

RunResult Fuzzer::TryReproduceCrash(ThreadContext* tc, Sample* sample, uint32_t init_timeout, uint32_t timeout) {
  RunResult result;

  for (int i = 0; i < crash_reproduce_retries; i++) {
    tc->pending_execs++;
    FlushPendingExecs(tc, false);

    if (!tc->sampleDelivery->DeliverSample(sample)) {
      WARN("Error delivering sample, retrying with a clean target");
      tc->instrumentation->CleanTarget();
      if (!tc->sampleDelivery->DeliverSample(sample)) {
        WARN("Repeatedly failed to deliver sample when reproducing a crash, the crashs will be saved as flaky");
        return HANG;
      }
    }

    result = tc->instrumentation->RunWithCrashAnalysis(tc->target_argc, tc->target_argv, init_timeout, timeout);
    tc->instrumentation->ClearCoverage();

    if (result == CRASH) return result;
  }

  return result;
}

void Fuzzer::SaveSample(ThreadContext *tc, Sample *sample, uint32_t init_timeout, uint32_t timeout, Sample *original_sample) {
  std::vector<Range> ranges;
  if (track_ranges) {
    // need to rerun the sample as the minimizer could have changed ranges
    Coverage tmp_coverage;
    RunResult result = RunSampleAndGetCoverage(tc, sample, &tmp_coverage, init_timeout, timeout);
    // this could fail, but the chance is it will be OK
    // If it fails and no ranges are extracted,
    // we'll just mutate the entire sample
    if (result == OK) {
      tc->range_tracker->ExtractRanges(&ranges);
    }
  }

  output_mutex.Lock();
  char fileindex[20];
  uint64_t saved_index = num_samples++;
  sprintf(fileindex, "%05lld", saved_index);
  string filename = string("sample_") + fileindex;
  string outfile = DirJoin(sample_dir, filename);
  output_mutex.Unlock();
  sample->Save(outfile.c_str());

  SampleQueueEntry *new_entry = new SampleQueueEntry();
  Sample *new_sample = new Sample(*sample);
  new_entry->sample = new_sample;
  new_entry->context = tc->mutator->CreateSampleContext(new_entry->sample);
  if(TrackHotOffsets()) {
    if (keep_samples_in_memory) {
      size_t mutation_offset = sample_trie.AddSample(new_sample);
      tc->mutator->AddHotOffset(new_entry->context, mutation_offset);
    } else if (original_sample) {
      size_t mutation_offset = original_sample->FindFirstDiff(*new_sample);
      tc->mutator->AddHotOffset(new_entry->context, mutation_offset);
    }
  }
  new_entry->priority = 0;
  new_entry->sample_index = saved_index;
  new_entry->sample_filename = filename;
  new_entry->ranges = ranges;
  if (tc->last_sample_exec_us > 0.0) {
    new_entry->avg_exec_us = tc->last_sample_exec_us;
  }

  if (!keep_samples_in_memory) {
    new_sample->filename = outfile;
    new_sample->FreeMemory();
  }

  queue_mutex.Lock();
  all_samples.push_back(new_sample);
  all_entries.push_back(new_entry);
  sample_queue.push(new_entry);
  queue_mutex.Unlock();
}

RunResult Fuzzer::RunSample(ThreadContext *tc, Sample *sample, int *has_new_coverage, bool trim, bool report_to_server, uint32_t init_timeout, uint32_t timeout, Sample *original_sample) {
  if (has_new_coverage) {
    *has_new_coverage = 0;
  }

  Coverage &initialCoverage = tc->initial_coverage;
  initialCoverage.clear();
  tc->last_sample_exec_us = 0.0;

  uint64_t init_start_us = (adaptive_sched && coverage_reproduce_retries == 0 && state == INPUT_SAMPLE_PROCESSING)
      ? GetCurTimeUs() : 0;
  RunResult result = RunSampleAndGetCoverage(tc, sample, &initialCoverage, init_timeout, timeout);
  if (init_start_us) {
    uint64_t dt = GetCurTimeUs() - init_start_us;
    tc->last_sample_exec_us = (dt > 0) ? (double)dt : 1.0;
  }

  if (result != OK) return result;

  if (!IsReturnValueInteresting(tc->instrumentation->GetReturnValue())) return result;

  if (initialCoverage.empty()) return result;

  if(!incremental_coverage) {
    Coverage new_thread_coverage;
    CoverageDifference(tc->thread_coverage, initialCoverage, new_thread_coverage);
    if(new_thread_coverage.empty()) return result;
  }
  
  // printf("found new coverage: \n");
  // PrintCoverage(initialCoverage);

  // the sample returned new coverage

  Coverage stableCoverage = initialCoverage;
  Coverage totalCoverage = initialCoverage;

  // have a clean target before retrying the sample
  if(clean_target_on_coverage) tc->instrumentation->CleanTarget();

  for (int i = 0; i < coverage_reproduce_retries; i++) {
    Coverage retryCoverage, tmpCoverage;

    uint64_t retry_start_us = (adaptive_sched && i == coverage_reproduce_retries - 1) ? GetCurTimeUs() : 0;
    result = RunSampleAndGetCoverage(tc, sample, &retryCoverage, init_timeout, timeout);
    if (result != OK) return result;
    if (retry_start_us) {
      uint64_t dt = GetCurTimeUs() - retry_start_us;
      tc->last_sample_exec_us = (dt > 0) ? (double)dt : 1.0;
    }

    // printf("Retry %d, coverage:\n", i);
    // PrintCoverage(retryCoverage);

    MergeCoverage(totalCoverage, retryCoverage);
    CoverageIntersection(stableCoverage, retryCoverage, tmpCoverage);

    stableCoverage = std::move(tmpCoverage);
  }

  Coverage variableCoverage;
  CoverageDifference(stableCoverage, totalCoverage, variableCoverage);

  // printf("Stable coverage:\n");
  // PrintCoverage(stableCoverage);
  // printf("Variable coverage:\n");
  // PrintCoverage(variableCoverage);

  if (InterestingSample(tc, sample, &stableCoverage, &variableCoverage)) {
    if (has_new_coverage) {
      *has_new_coverage = 1;
    }

    if (trim && minimize_samples) MinimizeSample(tc, sample, &stableCoverage, init_timeout, timeout);

    if (server && report_to_server) {
      server_mutex.Lock();
      server->ReportNewCoverage(&stableCoverage, sample);
      server_mutex.Unlock();
    }
    
    SaveSample(tc, sample, init_timeout, timeout, original_sample);
  } 
  
  if (!variableCoverage.empty() && server && report_to_server) {
    server_mutex.Lock();
    server->ReportNewCoverage(&variableCoverage, NULL);
    server_mutex.Unlock();
  }

  // printf("Total coverage:\n");
  // PrintCoverage(totalCoverage);

  if(incremental_coverage) {
    tc->instrumentation->IgnoreCoverage(totalCoverage);
  } else {
    MergeCoverage(tc->thread_coverage, totalCoverage);
  }

  return result;
}

void Fuzzer::MinimizeSample(ThreadContext *tc, Sample *sample, Coverage* stable_coverage, uint32_t init_timeout, uint32_t timeout) {
  Minimizer* minimizer = tc->minimizer;
  
  if (!minimizer) return;
  sample->DetachExternalBuffer();

  MinimizerContext* context = minimizer->CreateContext(sample);

  Sample test_sample = *sample;

  while (1) {
    if (!minimizer->MinimizeStep(&test_sample, context)) break;

    Coverage test_coverage;
    RunResult result = RunSampleAndGetCoverage(tc, &test_sample, &test_coverage, init_timeout, timeout);

    if (result != OK) break;

    if (!IsReturnValueInteresting(tc->instrumentation->GetReturnValue())
        || !CoverageContains(test_coverage, *stable_coverage))
    {
      minimizer->ReportFail(&test_sample, context);
      test_sample = *sample;
    } else {
      minimizer->ReportSuccess(&test_sample, context);
      *sample = test_sample;
    }
  }

  delete context;
}


std::unordered_set<uint64_t>* Fuzzer::GetOrCreateGlobalModCovLocked(const std::string& name) {
  for (auto& mc : fuzzer_coverage_sets) {
    if (_stricmp(mc.module_name.c_str(), name.c_str()) == 0) {
      return &mc.offsets;
    }
  }
  fuzzer_coverage_sets.push_back({name, {}});
  return &fuzzer_coverage_sets.back().offsets;
}

void Fuzzer::RebuildFuzzerCoverageLocked() {
  fuzzer_coverage.clear();
  fuzzer_coverage.reserve(fuzzer_coverage_sets.size());
  for (const auto& mc : fuzzer_coverage_sets) {
    if (mc.offsets.empty()) continue;
    OffsetSet os;
    os.insert(mc.offsets.begin(), mc.offsets.end());
    fuzzer_coverage.push_back(ModuleCoverage(mc.module_name, std::move(os)));
  }
}

void Fuzzer::SyncThreadCoverage(ThreadContext* tc) {
  if (!incremental_coverage) return;
  size_t cur_epoch = coverage_epoch.load(std::memory_order_acquire);
  if (tc->coverage_initialized && tc->synced_cov_epoch == cur_epoch) return;

  Coverage to_ignore;
  std::vector<Coverage*> pending_deltas;
  coverage_mutex.Lock();
  if (!tc->coverage_initialized) {
    for (const auto& mc : fuzzer_coverage_sets) {
      if (mc.offsets.empty()) continue;
      OffsetSet os;
      os.insert(mc.offsets.begin(), mc.offsets.end());
      to_ignore.push_back(ModuleCoverage(mc.module_name, std::move(os)));
    }
    tc->synced_cov_epoch = coverage_changelog.size();
    tc->coverage_initialized = true;
  } else {
    pending_deltas.reserve(coverage_changelog.size() - tc->synced_cov_epoch);
    for (size_t i = tc->synced_cov_epoch; i < coverage_changelog.size(); i++) {
      if (coverage_changelog[i].origin_thread_id == tc->thread_id) continue;
      pending_deltas.push_back(&coverage_changelog[i].cov);
    }
    tc->synced_cov_epoch = coverage_changelog.size();
  }
  coverage_mutex.Unlock();

  for (Coverage* delta : pending_deltas) {
    MergeCoverage(to_ignore, *delta);
  }

  if (!to_ignore.empty()) {
    tc->instrumentation->IgnoreCoverage(to_ignore);
  }
}

int Fuzzer::InterestingSample(ThreadContext *tc, Sample *sample, Coverage *stableCoverage, Coverage *variableCoverage) {
  Coverage new_stable_coverage;
  Coverage new_variable_coverage;
  Coverage delta_cov;
  size_t added_count = 0;

  coverage_mutex.Lock();
  for (const auto& mod : *stableCoverage) {
    auto* gset = GetOrCreateGlobalModCovLocked(mod.module_name);
    OffsetSet added_os;
    for (uint64_t off : mod.offsets) {
      if (gset->insert(off).second) {
        added_os.raw().push_back(off);
        added_count++;
      }
    }
    if (!added_os.empty()) {
      new_stable_coverage.push_back(ModuleCoverage(mod.module_name, added_os));
      delta_cov.push_back(ModuleCoverage(mod.module_name, std::move(added_os)));
    }
  }
  for (const auto& mod : *variableCoverage) {
    auto* gset = GetOrCreateGlobalModCovLocked(mod.module_name);
    OffsetSet added_os;
    for (uint64_t off : mod.offsets) {
      if (gset->insert(off).second) {
        added_os.raw().push_back(off);
        added_count++;
      }
    }
    if (!added_os.empty()) {
      new_variable_coverage.push_back(ModuleCoverage(mod.module_name, added_os));
      Coverage tmp;
      tmp.push_back(ModuleCoverage(mod.module_name, std::move(added_os)));
      MergeCoverage(delta_cov, tmp);
    }
  }
  if (!delta_cov.empty()) {
    total_fuzzer_offsets.fetch_add(added_count, std::memory_order_relaxed);
    coverage_changelog.push_back({tc->thread_id, std::move(delta_cov)});
    coverage_epoch.store(coverage_changelog.size(), std::memory_order_release);
  }
  coverage_mutex.Unlock();

  *stableCoverage = std::move(new_stable_coverage);
  *variableCoverage = std::move(new_variable_coverage);

  if (!stableCoverage->empty()) return 1;

  return 0;
}

void Fuzzer::SynchronizeAndGetJob(ThreadContext* tc, FuzzerJob* job) {
  queue_mutex.Lock();
  
  // handle saving and loading first (if needed).
  // first thread that enters this function restores state
  if(state == RESTORE_NEEDED) {
    RestoreState(tc);
    state = INPUT_SAMPLE_PROCESSING;
  }
  
  // only save state while fuzzing
  if(state == FUZZING) {
    uint64_t cur_time = GetCurTime();
    if((cur_time > last_save_time) &&
       (((cur_time - last_save_time) / 1000) > FUZZER_SAVE_INERVAL))
    {
      SaveState(tc);
      last_save_time = cur_time;
    }
  }
  
  // sync all_samples_local with all_samples
  if (all_samples.size() > tc->all_samples_local.size()) {
    size_t old_size = tc->all_samples_local.size();
    tc->all_samples_local.resize(all_samples.size());
    for (size_t i = old_size; i < all_samples.size(); i++) {
      tc->all_samples_local[i] = all_samples[i];
    }
  }

  // change state if needed

  if ((state == FUZZING) && server &&
    (GetCurTime() > (last_server_update_time_ms + server_update_interval_ms)))
  {
    last_server_update_time_ms = GetCurTime();
    uint64_t execs_snapshot = total_execs.load(std::memory_order_relaxed);
    queue_mutex.Unlock();
    std::list<Sample *> fetched_samples;
    server_mutex.Lock();
    server->GetUpdates(fetched_samples, execs_snapshot);
    server_mutex.Unlock();
    queue_mutex.Lock();
    if (!fetched_samples.empty()) {
      server_samples.splice(server_samples.end(), fetched_samples);
      state = SERVER_SAMPLE_PROCESSING;
    }
  }

  if (state == INPUT_SAMPLE_PROCESSING) {
    if (input_files.empty() && !samples_pending) {
      if (adaptive_sched && !all_entries.empty()) {
        std::vector<double> init_times;
        init_times.reserve(all_entries.size());
        for (SampleQueueEntry* e : all_entries) {
          if (!e->discarded && e->avg_exec_us > 0.0) {
            init_times.push_back(e->avg_exec_us);
          }
        }
        if (!init_times.empty()) {
          size_t mid = init_times.size() / 2;
          std::nth_element(init_times.begin(), init_times.begin() + mid, init_times.end());
          uint64_t med_us = (uint64_t)init_times[mid];
          if (med_us < 1) med_us = 1;
          global_avg_exec_us.store(med_us, std::memory_order_relaxed);
        }
      }
      if (server) {
        if(!skip_initial_server_sync) {
          server_mutex.Lock();
          coverage_mutex.Lock();
          RebuildFuzzerCoverageLocked();
          server->ReportNewCoverage(&fuzzer_coverage, NULL);
          coverage_mutex.Unlock();
          last_server_update_time_ms = GetCurTime();
          server->GetUpdates(server_samples, total_execs.load(std::memory_order_relaxed));
          server_mutex.Unlock();
        }
        last_server_update_time_ms = GetCurTime();
        state = SERVER_SAMPLE_PROCESSING;
      } else {
        state = FUZZING;
      }
    }
  }
  
  if (state == SERVER_SAMPLE_PROCESSING) {
    if (server_samples.empty() && !samples_pending) {
      state = FUZZING;
    }
  }

  if ((state == FUZZING) && (num_samples == 0)) {
    if (tc->mutator->CanGenerateSample()) {
      printf("Sample queue is empty, but the mutatator supports sample generation\n");
      printf("Will try to generate initial samples\n");
      state = GENERATING_SAMPLES;
    } else {
      FATAL("No interesting input files\n");
    }
  }

  if (state == GENERATING_SAMPLES
      && (sample_queue.size() >= MIN_SAMPLES_TO_GENERATE)
      && (!samples_pending))
  {
      state = FUZZING;
  }

  // create a job according to the state
  job->discard_sample = false;
  job->shared_borrow = false;
  if (state == FUZZING && !dry_run) {
    if (sample_queue.empty()) {
      SampleQueueEntry* borrow_entry = NULL;
      if (!all_entries.empty()) {
        size_t n = all_entries.size();
        for (size_t i = 0; i < n; i++) {
          size_t idx = (borrow_cursor + i) % n;
          SampleQueueEntry* cand = all_entries[idx];
          if (!cand->discarded) {
            borrow_entry = cand;
            borrow_cursor = (idx + 1) % n;
            break;
          }
        }
      }
      if (borrow_entry) {
        if (borrow_entry->active_workers == 0) {
          borrow_entry->sample->EnsureLoaded();
        }
        borrow_entry->active_workers++;
        job->type = FUZZ;
        job->entry = borrow_entry;
        job->shared_borrow = true;
      } else {
        job->type = WAIT;
      }
    } else {
      job->type = FUZZ;
      job->entry = sample_queue.top();
      sample_queue.pop();
      if (job->entry->active_workers == 0) {
        job->entry->sample->EnsureLoaded();
      }
      job->entry->active_workers++;
    }
  } else if (state == INPUT_SAMPLE_PROCESSING) {
    if (input_files.empty()) {
      job->type = WAIT;
    } else {
      job->type = PROCESS_SAMPLE;
      std::string filename = input_files.front();
      input_files.pop_front();
      printf("Running input sample %s\n", filename.c_str());
      job->sample = new Sample();
      job->sample->Load(filename.c_str());
      if (job->sample->size > Sample::max_size) {
        WARN("Input sample larger than maximum sample size. Will be trimmed");
        job->sample->Trim(Sample::max_size);
      }
      samples_pending++;
    }
  } else if (state == SERVER_SAMPLE_PROCESSING) {
    if (server_samples.empty()) {
      job->type = WAIT;
    } else {
      job->type = PROCESS_SAMPLE;
      job->sample = server_samples.front();
      server_samples.pop_front();
      samples_pending++;
    }
  } else if (state == GENERATING_SAMPLES) {
    if (sample_queue.size() >= MIN_SAMPLES_TO_GENERATE) {
      job->type = WAIT;
    } else {
      job->type = PROCESS_SAMPLE;
      job->sample = new Sample();
      tc->mutator->GenerateSample(job->sample, tc->prng);
      samples_pending++;
    }
  } else {
    job->type = WAIT;
  }

  queue_mutex.Unlock();
}

void Fuzzer::JobDone(FuzzerJob* job) {
  queue_mutex.Lock();

  if (job->type == FUZZ) {
    if (job->entry->active_workers > 0) {
      job->entry->active_workers--;
    }
    if (!keep_samples_in_memory && job->entry->active_workers == 0) {
      job->entry->sample->FreeMemory();
    }
    if (!job->shared_borrow) {
      if (job->discard_sample) {
        job->entry->discarded = 1;
        num_samples_discarded++;
      } else {
        sample_queue.push(job->entry);
      }
    }
  } else if (job->type == PROCESS_SAMPLE) {
    delete job->sample;
    samples_pending--;
  }

  queue_mutex.Unlock();
}

void Fuzzer::FuzzJob(ThreadContext* tc, FuzzerJob* job) {
  SampleQueueEntry* entry = job->entry;
  MutatorSampleContext* mut_ctx = entry->context;
  MutatorSampleContext* temp_ctx = NULL;
  if (job->shared_borrow) {
    temp_ctx = tc->mutator->CreateSampleContext(entry->sample);
    mut_ctx = temp_ctx;
  }

  tc->mutator->InitRound(entry->sample, mut_ctx);

  if (track_ranges) tc->mutator->SetRanges(&entry->ranges);

  if (!quiet) {
    uint64_t now_ms = GetCurTime();
    if (now_ms - tc->last_log_time_ms >= 1000) {
      tc->last_log_time_ms = now_ms;
      printf("Fuzzing sample %05lld\n", entry->sample_index);
    }
  }

  job->discard_sample = false;

  Sample mutated_sample;
  size_t shm_cap = 0;
  unsigned char *shm_buf = tc->sampleDelivery->GetSHMDataBuffer(&shm_cap);
  if (shm_buf && shm_cap >= Sample::max_size) {
    mutated_sample.AttachExternalBuffer((char *)shm_buf, shm_cap);
  }
  uint32_t round_iter = 0;
  uint32_t iters_since_cov = 0;
  uint64_t round_start_us = adaptive_sched ? GetCurTimeUs() : 0;
  double base_us = adaptive_sched ? (double)global_avg_exec_us.load(std::memory_order_relaxed) : 0.0;
  bool is_slow_entry = (base_us > 0.0 && entry->avg_exec_us > base_us * 1.5);
  while (1) {
    if (g_stop_requested.load(std::memory_order_relaxed)) break;
    if (max_execs > 0 && total_execs.load(std::memory_order_relaxed) >= max_execs) {
      g_stop_requested.store(true, std::memory_order_relaxed);
      break;
    }
    if ((round_iter++ & 31) == 0) {
      SyncThreadCoverage(tc);
    }
    if (shm_buf && shm_cap >= Sample::max_size && !mutated_sample.IsExternalBuffer()) {
      mutated_sample.AttachExternalBuffer((char *)shm_buf, shm_cap);
    }
    mutated_sample.AssignBytes(*entry->sample);
    if (!tc->mutator->Mutate(&mutated_sample, tc->prng, tc->all_samples_local)) break;
    if (mutated_sample.size > Sample::max_size) {
      continue;
    }

    int has_new_coverage;
    RunResult result = RunSample(tc, &mutated_sample, &has_new_coverage, true, true, init_timeout, timeout, entry->sample);
    if (!job->shared_borrow) {
      AdjustSamplePriority(tc, entry, has_new_coverage);
    }
    tc->mutator->NotifyResult(result, has_new_coverage);

    if (has_new_coverage) {
      iters_since_cov = 0;
    } else {
      iters_since_cov++;
    }

    if (!job->shared_borrow) {
      entry->num_runs++;
      if (has_new_coverage) {
        entry->num_newcoverage++;
        if(TrackHotOffsets()) {
          size_t diff_offset = entry->sample->FindFirstDiff(mutated_sample);
          tc->mutator->AddHotOffset(entry->context, diff_offset);
        }
      }

      if (result == HANG) entry->num_hangs++;
      if (result == CRASH) entry->num_crashes++;
      if ((entry->num_hangs > 10) &&
        (entry->num_hangs > (entry->num_runs * acceptable_hang_ratio)))
      {
        WARN("Sample %lld produces too many hangs. Discarding\n", entry->sample_index);
        job->discard_sample = true;
        break;
      }
      if ((entry->num_crashes > 100) &&
        (entry->num_crashes > (entry->num_runs * acceptable_crash_ratio)))
      {
        WARN("Sample %lld produces too many crashes. Discarding\n", entry->sample_index);
        job->discard_sample = true;
        break;
      }
    } else if (has_new_coverage && TrackHotOffsets()) {
      size_t diff_offset = entry->sample->FindFirstDiff(mutated_sample);
      tc->mutator->AddHotOffset(entry->context, diff_offset);
    }

    if (adaptive_sched && base_us > 0.0 && round_iter >= 16 && iters_since_cov >= 16 &&
        (is_slow_entry || (round_iter & 7) == 0)) {
      uint64_t elapsed_us = GetCurTimeUs() - round_start_us;
      if ((double)elapsed_us > base_us * 64.0 &&
          (double)elapsed_us > base_us * (double)round_iter * 1.5) {
        break;
      }
    }
  }

  if (adaptive_sched && round_iter > 0) {
    uint64_t elapsed_us = GetCurTimeUs() - round_start_us;
    double sample_exec_us = (double)elapsed_us / (double)round_iter;
    if (!job->shared_borrow) {
      entry->avg_exec_us = (entry->avg_exec_us <= 0.0)
          ? sample_exec_us
          : (0.8 * entry->avg_exec_us + 0.2 * sample_exec_us);
    }
    uint64_t new_us = (uint64_t)sample_exec_us;
    if (new_us < 1) new_us = 1;
    uint64_t cur_avg = global_avg_exec_us.load(std::memory_order_relaxed);
    uint64_t updated_avg = (cur_avg == 0) ? new_us : ((cur_avg * 15 + new_us) / 16);
    global_avg_exec_us.store(updated_avg, std::memory_order_relaxed);
  }

  if (temp_ctx) {
    delete temp_ctx;
  }
  FlushPendingExecs(tc, true);
}

void Fuzzer::ProcessSample(ThreadContext* tc, FuzzerJob* job) {
  int has_new_coverage = 0;
  job->sample->EnsureLoaded();
  RunResult result = RunSample(tc, job->sample, &has_new_coverage, false, false, init_timeout, corpus_timeout, NULL);
  if (result == CRASH) {
    WARN("Input sample resulted in a crash");
  } else if (result == HANG) {
    WARN("Input sample resulted in a hang");
  } else if (!has_new_coverage) {
    if(add_all_inputs) {
      SaveSample(tc, job->sample, init_timeout, corpus_timeout, NULL);
    } else if(state != GENERATING_SAMPLES) {
      WARN("Input sample has no new stable coverage");
    }
  }
  FlushPendingExecs(tc, true);
}

void Fuzzer::RunFuzzerThread(ThreadContext *tc) {
  while (!g_stop_requested.load(std::memory_order_relaxed)) {
    FuzzerJob job;

    SynchronizeAndGetJob(tc, &job);
    if (g_stop_requested.load(std::memory_order_relaxed)) {
      JobDone(&job);
      break;
    }

    switch (job.type) {
    case WAIT:
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
      Sleep(5);
#else
      usleep(5000);
#endif
      break;
    case PROCESS_SAMPLE:
      SyncThreadCoverage(tc);
      ProcessSample(tc, &job);
      break;
    case FUZZ:
      SyncThreadCoverage(tc);
      FuzzJob(tc, &job);
      break;
    default:
      FATAL("Unknown job type");
      break;
    }

    JobDone(&job);
  }

  FlushPendingExecs(tc, true);
  tc->instrumentation->CleanTarget();
  active_threads.fetch_sub(1, std::memory_order_relaxed);
}

void Fuzzer::DumpCoverage() {
  std::string out_file = DirJoin(out_dir, "coverage.txt");
  WriteCoverage(fuzzer_coverage, out_file.c_str());
}

void Fuzzer::SaveState(ThreadContext *tc) {
  // don't save during input sample processing
  if(state == INPUT_SAMPLE_PROCESSING) return;

  output_mutex.Lock();
  coverage_mutex.Lock();
  RebuildFuzzerCoverageLocked();
  Coverage cov_snapshot = fuzzer_coverage;
  coverage_mutex.Unlock();
 
  std::string out_file = DirJoin(out_dir, std::string("state.dat"));
  std::string tmp_file = out_file + ".tmp";
  FILE *fp = fopen(tmp_file.c_str(), "wb");
  if (!fp) {
    FATAL("Error saving state");
  }

  fwrite(&num_samples, sizeof(num_samples), 1, fp);
  fwrite(&num_samples_discarded, sizeof(num_samples_discarded), 1, fp);
  uint64_t execs_val = total_execs.load(std::memory_order_relaxed);
  fwrite(&execs_val, sizeof(execs_val), 1, fp);

  WriteCoverageBinary(cov_snapshot, fp);
  
  tc->mutator->SaveGlobalState(fp);
  
  uint64_t num_entries = all_entries.size();
  fwrite(&num_entries, sizeof(num_entries), 1, fp);
  for(SampleQueueEntry *entry : all_entries) {
    entry->Save(fp);
    tc->mutator->SaveContext(entry->context, fp);
  }

  if (server) server->SaveState(fp);

  // let every correctly saved state end with
  // hex('fuzzstat');
  uint64_t sentry = 0x66757a7a73746174;
  fwrite(&sentry, sizeof(sentry), 1, fp);

  // optional backward-compatible timing metadata block: hex('timestat')
  uint64_t timing_magic = 0x74696d6573746174ULL;
  fwrite(&timing_magic, sizeof(timing_magic), 1, fp);
  uint64_t saved_global_avg_us = global_avg_exec_us.load(std::memory_order_relaxed);
  fwrite(&saved_global_avg_us, sizeof(saved_global_avg_us), 1, fp);
  fwrite(&num_entries, sizeof(num_entries), 1, fp);
  for (SampleQueueEntry *entry : all_entries) {
    double avg_us = entry->avg_exec_us;
    fwrite(&avg_us, sizeof(avg_us), 1, fp);
  }

  fclose(fp);
#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
  MoveFileExA(tmp_file.c_str(), out_file.c_str(), MOVEFILE_REPLACE_EXISTING);
#else
  rename(tmp_file.c_str(), out_file.c_str());
#endif

  if(dump_coverage) {
    std::string cov_file = DirJoin(out_dir, "coverage.txt");
    WriteCoverage(cov_snapshot, cov_file.c_str());
  }

  output_mutex.Unlock();
}

void Fuzzer::RestoreState(ThreadContext *tc) {
  output_mutex.Lock();
  coverage_mutex.Lock();
  
  std::string out_file = DirJoin(out_dir, std::string("state.dat"));
  FILE *fp = fopen(out_file.c_str(), "rb");
  if (!fp) {
    FATAL("Error restoring state. Did the previous session run long enough for state to be saved?");
  }

  fread(&num_samples, sizeof(num_samples), 1, fp);
  fread(&num_samples_discarded, sizeof(num_samples_discarded), 1, fp);
  uint64_t execs_val = 0;
  fread(&execs_val, sizeof(execs_val), 1, fp);
  total_execs.store(execs_val, std::memory_order_relaxed);
 
  ReadCoverageBinary(fuzzer_coverage, fp);
  fuzzer_coverage_sets.clear();
  size_t restored_offsets = 0;
  for (const auto& mod : fuzzer_coverage) {
    auto* gset = GetOrCreateGlobalModCovLocked(mod.module_name);
    gset->insert(mod.offsets.begin(), mod.offsets.end());
    restored_offsets += mod.offsets.size();
  }
  total_fuzzer_offsets.store(restored_offsets, std::memory_order_relaxed);
  
  tc->mutator->LoadGlobalState(fp);

  uint64_t num_entries;
  fread(&num_entries, sizeof(num_entries), 1, fp);

  for (uint64_t i = 0; i < num_entries; i++) {
    Sample *sample = new Sample();
    SampleQueueEntry *entry = new SampleQueueEntry;
    entry->Load(fp);
    string outfile = DirJoin(sample_dir, entry->sample_filename);
    sample->Load(outfile.c_str());
    entry->sample = sample;
    entry->context = tc->mutator->CreateSampleContext(sample);
    tc->mutator->LoadContext(entry->context, fp);

    if (TrackHotOffsets()) {
      if (keep_samples_in_memory) {
        sample_trie.AddSample(entry->sample);
      }
    }

    if (!keep_samples_in_memory) {
      entry->sample->filename = outfile;
      entry->sample->FreeMemory();
    }

    all_samples.push_back(sample);
    all_entries.push_back(entry);
    if(!entry->discarded) sample_queue.push(entry);
  }
  
  if (server) server->LoadState(fp);

  uint64_t sentry;
  fread(&sentry, sizeof(sentry), 1, fp);
  if (sentry != 0x66757a7a73746174) {
    FATAL("State could not be restored correctly");
  }

  uint64_t timing_magic = 0;
  if (fread(&timing_magic, sizeof(timing_magic), 1, fp) == 1 &&
      timing_magic == 0x74696d6573746174ULL) {
    uint64_t saved_global_avg_us = 0;
    uint64_t timing_entries = 0;
    if (fread(&saved_global_avg_us, sizeof(saved_global_avg_us), 1, fp) == 1 &&
        fread(&timing_entries, sizeof(timing_entries), 1, fp) == 1 &&
        timing_entries == all_entries.size()) {
      std::vector<double> restored_times;
      restored_times.reserve(all_entries.size());
      for (uint64_t i = 0; i < timing_entries; i++) {
        double avg_us = 0.0;
        if (fread(&avg_us, sizeof(avg_us), 1, fp) != 1) break;
        all_entries[i]->avg_exec_us = avg_us;
        if (!all_entries[i]->discarded && avg_us > 0.0) {
          restored_times.push_back(avg_us);
        }
      }
      if (!restored_times.empty()) {
        size_t mid = restored_times.size() / 2;
        std::nth_element(restored_times.begin(), restored_times.begin() + mid, restored_times.end());
        uint64_t med_us = (uint64_t)restored_times[mid];
        if (med_us < 1) med_us = 1;
        global_avg_exec_us.store(med_us, std::memory_order_relaxed);
      } else if (saved_global_avg_us > 0) {
        global_avg_exec_us.store(saved_global_avg_us, std::memory_order_relaxed);
      }
    }
  }

  fclose(fp);
  
  coverage_mutex.Unlock();
  output_mutex.Unlock();
}

void Fuzzer::AdjustSamplePriority(ThreadContext *tc, SampleQueueEntry *entry, int found_new_coverage) {
  if (found_new_coverage) {
    entry->priority = 0;
  } else if (adaptive_sched && entry->avg_exec_us > 0.0) {
    double base_us = (double)global_avg_exec_us.load(std::memory_order_relaxed);
    if (base_us >= 1.0) {
      double penalty = entry->avg_exec_us / base_us;
      if (penalty < 0.25) penalty = 0.25;
      if (penalty > 4.0) penalty = 4.0;
      if (entry->num_newcoverage > 0) {
        double yield = (double)entry->num_newcoverage / (double)(entry->num_runs + 32);
        double boost = 1.0 / (1.0 + yield * 16.0);
        if (boost < 0.5) boost = 0.5;
        penalty *= boost;
      } else if (entry->num_runs > 1000) {
        penalty *= 1.35;
      }
      entry->priority -= penalty;
    } else {
      entry->priority--;
    }
  } else {
    entry->priority--;
  }
}

Fuzzer::ThreadContext *Fuzzer::CreateThreadContext(int argc, char **argv, int thread_id) {
  ThreadContext *tc = new ThreadContext();

  // copy arguments for each thread
  tc->target_argc = target_argc;
  tc->target_argv = (char **)malloc((target_argc + 1) * sizeof(char *));
  for (int i = 0; i < target_argc; i++) {
    tc->target_argv[i] = target_argv[i];
  }
  tc->target_argv[target_argc] = NULL;

  tc->thread_id = thread_id;
  tc->fuzzer = this;
  tc->prng = CreatePRNG(argc, argv, tc);
  tc->mutator = CreateMutator(argc, argv, tc);
  tc->instrumentation = CreateInstrumentation(argc, argv, tc);
  tc->sampleDelivery = CreateSampleDelivery(argc, argv, tc);
  tc->minimizer = CreateMinimizer(argc, argv, tc);
  tc->range_tracker = CreateRangeTracker(argc, argv, tc);
  tc->coverage_initialized = false;
  tc->synced_cov_epoch = 0;
  
  return tc;
}

bool Fuzzer::MagicOutputFilter(Sample *original_sample, Sample *output_sample, const char *magic, size_t magic_size) {
  if((original_sample->size >= magic_size) && !memcmp(original_sample->bytes, magic, magic_size)) {
    return false;
  }
  
  *output_sample = *original_sample;
  for(int i = 0; i < magic_size; i++) {
    if(i >= output_sample->size) break;
    output_sample->bytes[i] = magic[i];
  }
  return true;
}

void Fuzzer::ReplaceTargetCmdArg(ThreadContext *tc, const std::string &search, const std::string &replace) {
  for (int i = 0; i < tc->target_argc; i++) {
    std::string arg(tc->target_argv[i]);
    size_t pos = 0;
    bool arg_modified = false;
    while((pos = arg.find(search, pos)) != std::string::npos) {
        arg.replace(pos, search.length(), replace);
        pos += replace.length();
        arg_modified = true;
    }
    if(arg_modified) {
      char* arg_buf = (char*)malloc(arg.length() + 1);
      strcpy(arg_buf, arg.c_str());
      tc->target_argv[i] = arg_buf;
    }
  }
}

PRNG *Fuzzer::CreatePRNG(int argc, char **argv, ThreadContext *tc) {
  return new XoshiroPRNG();
}

Instrumentation *Fuzzer::CreateInstrumentation(int argc, char **argv, ThreadContext *tc) {
  Instrumentation *instrumentation = NULL;

#if defined(linux) && !defined(__ANDROID__)
  char *option = GetOption("-instrumentation", argc, argv);
  if(option && !strcmp(option, "sancov")) {
    instrumentation = new SanCovInstrumentation(tc->thread_id);
  }
#endif

  if(!instrumentation) {
    instrumentation = new TinyInstInstrumentation();
  }

  instrumentation->Init(argc, argv);
  return instrumentation;
}

SampleDelivery *Fuzzer::CreateSampleDelivery(int argc, char **argv, ThreadContext *tc) {
  char *option = GetOption("-delivery", argc, argv);
  if (!option || !strcmp(option, "file")) {

    string extension = "";
    char *extension_opt = GetOption("-file_extension", argc, argv);
    if(extension_opt) {
      extension = string(".") + string(extension_opt);
    }

    string outfile = DirJoin(delivery_dir, string("input_") + std::to_string(tc->thread_id) + extension);
    ReplaceTargetCmdArg(tc, "@@", outfile);

    FileSampleDelivery* sampleDelivery = new FileSampleDelivery();
    sampleDelivery->Init(argc, argv);
    sampleDelivery->SetFilename(outfile);
    return sampleDelivery;

  } else if (!strcmp(option, "shmem")) {

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    string shm_name = string("shm_fuzz_") + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(tc->thread_id);
#else
    string shm_name = string("/shm_fuzz_") + std::to_string(getpid()) + "_" + std::to_string(tc->thread_id);
#endif
    ReplaceTargetCmdArg(tc, "@@", shm_name);

    SHMSampleDelivery* sampleDelivery = new SHMSampleDelivery((char*)shm_name.c_str(), Sample::max_size + 4);
    sampleDelivery->Init(argc, argv);
    return sampleDelivery;
  } else {
    FATAL("Unknown sample delivery option");
  }
}

RangeTracker* Fuzzer::CreateRangeTracker(int argc, char** argv, ThreadContext* tc) {
  if (!track_ranges) {
    return new RangeTracker();
  } else {
  #if defined(WIN32) || defined(_WIN32) || defined(__WIN32)
    string shm_name = string("shm_ranges_") + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(tc->thread_id);
#else
    string shm_name = string("/shm_ranges_") + std::to_string(getpid()) + "_" + std::to_string(tc->thread_id);
#endif
    ReplaceTargetCmdArg(tc, "@ranges@", shm_name);

    return new SHMRangeTracker((char*)shm_name.c_str(), RANGE_SHM_SIZE);
  }
}

Minimizer* Fuzzer::CreateMinimizer(int argc, char** argv, ThreadContext* tc) {
  SimpleTrimmer* trimmer = new SimpleTrimmer();
  return trimmer;
}

bool Fuzzer::OutputFilter(Sample *original_sample, Sample *output_sample, ThreadContext* tc) {
  // use the original sample
  return false;
}

void Fuzzer::SampleQueueEntry::Save(FILE *fp) {
  uint64_t filename_size = sample_filename.size();
  fwrite(&filename_size, sizeof(filename_size), 1, fp);
  fwrite(sample_filename.data(), filename_size, 1, fp);
  
  fwrite(&priority, sizeof(priority), 1, fp);
  fwrite(&sample_index, sizeof(sample_index), 1, fp);
  fwrite(&num_runs, sizeof(num_runs), 1, fp);
  fwrite(&num_crashes, sizeof(num_crashes), 1, fp);
  fwrite(&num_hangs, sizeof(num_hangs), 1, fp);
  fwrite(&num_newcoverage, sizeof(num_newcoverage), 1, fp);
  fwrite(&discarded, sizeof(discarded), 1, fp);

  uint64_t ranges_size = ranges.size();
  fwrite(&ranges_size, sizeof(ranges_size), 1, fp);
  fwrite(ranges.data(), sizeof(ranges[0]), ranges_size, fp);
}

void Fuzzer::SampleQueueEntry::Load(FILE *fp) {
  uint64_t filename_size;
  fread(&filename_size, sizeof(filename_size), 1, fp);
  char *str_buf = (char *)malloc(filename_size + 1);
  fread(str_buf, filename_size, 1, fp);
  str_buf[filename_size] = 0;
  sample_filename = str_buf;
  free(str_buf);
  
  fread(&priority, sizeof(priority), 1, fp);
  fread(&sample_index, sizeof(sample_index), 1, fp);
  fread(&num_runs, sizeof(num_runs), 1, fp);
  fread(&num_crashes, sizeof(num_crashes), 1, fp);
  fread(&num_hangs, sizeof(num_hangs), 1, fp);
  fread(&num_newcoverage, sizeof(num_newcoverage), 1, fp);
  fread(&discarded, sizeof(discarded), 1, fp);

  uint64_t ranges_size;
  fread(&ranges_size, sizeof(ranges_size), 1, fp);
  ranges.resize(ranges_size);
  fread(ranges.data(), sizeof(ranges[0]), ranges_size, fp);
}
