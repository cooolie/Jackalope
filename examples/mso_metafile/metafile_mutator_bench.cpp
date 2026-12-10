#include "mutators/metafile/jackalope_metafile_mutator.h"
#include "prng.h"
#include "sample.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

static double elapsed_sec(Clock::time_point t0, Clock::time_point t1) {
  return std::chrono::duration<double>(t1 - t0).count();
}

static const char *fmt_name(metafile::SampleFormat f) {
  switch (f) {
  case metafile::SampleFormat::Wmf: return "WMF";
  case metafile::SampleFormat::PlaceableWmf: return "PlaceableWMF";
  case metafile::SampleFormat::Emf: return "EMF";
  case metafile::SampleFormat::EmfPlus: return "EMF+";
  default: return "Unknown";
  }
}

struct SeedEntry {
  std::string path;
  std::vector<uint8_t> bytes;
  metafile::SampleFormat fmt;
};

static std::vector<SeedEntry> load_seeds(const fs::path &dir, size_t max_files) {
  std::vector<SeedEntry> out;
  if (!fs::exists(dir)) return out;
  for (auto &entry : fs::recursive_directory_iterator(dir)) {
    if (!entry.is_regular_file()) continue;
    std::ifstream ifs(entry.path(), std::ios::binary | std::ios::ate);
    if (!ifs) continue;
    auto sz = ifs.tellg();
    if (sz <= 0 || sz > (1 << 20)) continue;
    ifs.seekg(0);
    SeedEntry s;
    s.path = entry.path().string();
    s.bytes.resize(static_cast<size_t>(sz));
    ifs.read(reinterpret_cast<char *>(s.bytes.data()), sz);
    s.fmt = metafile::detect_sample_format(s.bytes);
    out.push_back(std::move(s));
    if (max_files > 0 && out.size() >= max_files) break;
  }
  return out;
}

int main(int argc, char **argv) {
  fs::path seed_dir = (argc >= 2) ? fs::path(argv[1])
      : fs::path("F:\\antigravity\\tmp\\metafile\\corpus\\seeds");
  size_t iters = (argc >= 3) ? static_cast<size_t>(std::strtoull(argv[2], nullptr, 10)) : 50000;
  size_t max_files = (argc >= 4) ? static_cast<size_t>(std::strtoull(argv[3], nullptr, 10)) : 0;

  auto t_load0 = Clock::now();
  auto seeds = load_seeds(seed_dir, max_files);
  auto t_load1 = Clock::now();
  if (seeds.empty()) {
    fprintf(stderr, "[!] No seeds found in %s\n", seed_dir.string().c_str());
    return 1;
  }

  size_t counts[5] = {};
  size_t total_seed_bytes = 0;
  std::vector<size_t> by_fmt[5];
  for (size_t i = 0; i < seeds.size(); ++i) {
    int k = static_cast<int>(seeds[i].fmt);
    counts[k]++;
    by_fmt[k].push_back(i);
    total_seed_bytes += seeds[i].bytes.size();
  }
  printf("[*] Loaded %zu seeds (%.2f MB) in %.3f s  [WMF=%zu, PlaceableWMF=%zu, EMF=%zu, EMF+=%zu, Unknown=%zu]\n",
         seeds.size(), total_seed_bytes / (1024.0 * 1024.0), elapsed_sec(t_load0, t_load1),
         counts[1], counts[2], counts[3], counts[4], counts[0]);

  // 1. RecordPool indexing benchmark
  metafile::RecordPool pool;
  auto t_pool0 = Clock::now();
  for (const auto &s : seeds) {
    pool.add_sample(s.bytes);
  }
  auto t_pool1 = Clock::now();
  printf("[1. RecordPool::add_sample] %zu seeds -> %.4f s (%.1f seeds/s) | pool: wmf=%zu, emf=%zu, emf+=%zu\n",
         seeds.size(), elapsed_sec(t_pool0, t_pool1),
         seeds.size() / elapsed_sec(t_pool0, t_pool1),
         pool.wmf_count(), pool.emf_count(), pool.plus_count());

  // 2. Per-format mutate_one benchmark
  printf("\n[2. mutate_one by format] (%zu iters each, max_steps=4, FixupMode::Random)\n", iters / 5);
  size_t fmt_iters = iters / 5;
  for (int f = 1; f <= 4; ++f) {
    if (by_fmt[f].empty()) continue;
    metafile::MutateOptions opts;
    opts.max_steps = 4;
    opts.record_pool = &pool;
    size_t out_bytes = 0;
    size_t non_empty = 0;
    auto t0 = Clock::now();
    for (size_t i = 0; i < fmt_iters; ++i) {
      opts.rng_seed = 0x9e3779b97f4a7c15ULL * (i + 1) + static_cast<uint64_t>(f);
      const auto &s = seeds[by_fmt[f][i % by_fmt[f].size()]];
      auto out = metafile::mutate_one(s.bytes, opts);
      if (!out.empty()) {
        ++non_empty;
        out_bytes += out.size();
      }
    }
    auto t1 = Clock::now();
    double dt = elapsed_sec(t0, t1);
    printf("  %-13s: %7.1f ops/s | %6.2f us/op | avg_out=%5.0f B | ok=%zu/%zu\n",
           fmt_name(static_cast<metafile::SampleFormat>(f)),
           fmt_iters / dt, (dt * 1e6) / fmt_iters,
           non_empty ? static_cast<double>(out_bytes) / non_empty : 0.0,
           non_empty, fmt_iters);
  }

  // 3. Mixed mutate_one vs crossover benchmark
  {
    metafile::MutateOptions opts;
    opts.max_steps = 4;
    opts.record_pool = &pool;
    size_t out_bytes = 0;
    auto t0 = Clock::now();
    for (size_t i = 0; i < iters; ++i) {
      opts.rng_seed = 0x123456789abcdef0ULL ^ (i * 0x9e3779b97f4a7c15ULL);
      const auto &s = seeds[i % seeds.size()];
      auto out = metafile::mutate_one(s.bytes, opts);
      out_bytes += out.size();
    }
    auto t1 = Clock::now();
    double dt = elapsed_sec(t0, t1);
    printf("\n[3. Mixed mutate_one] %zu iters in %.4f s -> %.1f ops/s (%.2f us/op, %.1f MB/s)\n",
           iters, dt, iters / dt, (dt * 1e6) / iters,
           (out_bytes / (1024.0 * 1024.0)) / dt);
  }
  {
    metafile::MutateOptions opts;
    opts.max_steps = 4;
    opts.record_pool = &pool;
    size_t out_bytes = 0;
    size_t cx_iters = iters / 2;
    auto t0 = Clock::now();
    for (size_t i = 0; i < cx_iters; ++i) {
      opts.rng_seed = 0xfedcba9876543210ULL ^ (i * 0x9e3779b97f4a7c15ULL);
      const auto &a = seeds[i % seeds.size()];
      const auto &b = seeds[(i * 7 + 13) % seeds.size()];
      auto out = metafile::crossover(a.bytes, b.bytes, opts);
      out_bytes += out.size();
    }
    auto t1 = Clock::now();
    double dt = elapsed_sec(t0, t1);
    printf("[4. Mixed crossover]  %zu iters in %.4f s -> %.1f ops/s (%.2f us/op, %.1f MB/s)\n",
           cx_iters, dt, cx_iters / dt, (dt * 1e6) / cx_iters,
           (out_bytes / (1024.0 * 1024.0)) / dt);
  }

  // 4. JackalopeMetafileMutator adapter 1T vs 4T benchmark
  std::vector<Sample *> all_samples;
  all_samples.reserve(seeds.size());
  for (const auto &s : seeds) {
    auto *sm = new Sample();
    sm->Init(reinterpret_cast<const char *>(s.bytes.data()), s.bytes.size());
    all_samples.push_back(sm);
  }

  auto run_adapter = [&](int nthreads, size_t per_thread_iters) {
    std::atomic<size_t> total_bytes{0};
    auto t0 = Clock::now();
    std::vector<std::thread> threads;
    for (int t = 0; t < nthreads; ++t) {
      threads.emplace_back([&, t]() {
        metafile::MutateOptions opts;
        opts.max_steps = 4;
        metafile::JackalopeMetafileMutator mut(opts, 25, 0);
        XoshiroPRNG prng;
        Sample cur;
        size_t local_bytes = 0;
        for (size_t i = 0; i < per_thread_iters; ++i) {
          Sample *src = all_samples[(i + static_cast<size_t>(t) * 97) % all_samples.size()];
          cur.Init(src->bytes, src->size);
          if (mut.Mutate(&cur, &prng, all_samples)) {
            local_bytes += cur.size;
          }
        }
        total_bytes.fetch_add(local_bytes, std::memory_order_relaxed);
      });
    }
    for (auto &th : threads) th.join();
    auto t1 = Clock::now();
    double dt = elapsed_sec(t0, t1);
    size_t tot = per_thread_iters * static_cast<size_t>(nthreads);
    printf("[5. JackalopeMetafileMutator %dT (cx=25%%)] %zu ops in %.4f s -> %.1f ops/s (%.2f us/op/T, %.1f MB/s)\n",
           nthreads, tot, dt, tot / dt, (dt * 1e6 * nthreads) / tot,
           (total_bytes.load() / (1024.0 * 1024.0)) / dt);
  };

  printf("\n");
  run_adapter(1, iters);
  run_adapter(4, iters);

  for (Sample *sm : all_samples) delete sm;
  return 0;
}
