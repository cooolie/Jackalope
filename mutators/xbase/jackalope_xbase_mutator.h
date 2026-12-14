#pragma once

#include "xbase_fuzz_mutator.h"

#include "minimizer.h"
#include "mutator.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace xbase {

class JackalopeXBaseMutator : public Mutator {
public:
  explicit JackalopeXBaseMutator(
      MutateOptions options = {},
      std::uint32_t crossover_percent = 25,
      std::size_t mutations_per_round = 0) noexcept
      : base_options_(options),
        crossover_percent_(crossover_percent),
        mutations_per_round_(mutations_per_round) {}

  void InitRound(Sample * /*input_sample*/, MutatorSampleContext * /*context*/) override {
    round_count_ = 0;
  }

  bool Mutate(Sample *inout_sample, PRNG *prng, std::vector<Sample *> &all_samples) override {
    if (!inout_sample || !prng) return false;
    if (mutations_per_round_ > 0 && round_count_ >= mutations_per_round_) {
      return false;
    }
    ++round_count_;

    const std::uint64_t hi = static_cast<std::uint64_t>(prng->Rand());
    const std::uint64_t lo = static_cast<std::uint64_t>(prng->Rand());
    const std::uint64_t seed = (hi << 32) ^ lo ^ (round_count_ * 0x9E3779B97F4A7C15ull);

    std::span<const std::uint8_t> in_span(
        reinterpret_cast<const std::uint8_t *>(inout_sample->bytes),
        inout_sample->size);

    std::vector<std::uint8_t> out;
    if (crossover_percent_ > 0 && all_samples.size() > 1 &&
        (prng->Rand() % 100u) < crossover_percent_) {
      Sample *other = all_samples[prng->Rand() % all_samples.size()];
      if (other && other->bytes && other->size > 0) {
        std::span<const std::uint8_t> other_span(
            reinterpret_cast<const std::uint8_t *>(other->bytes),
            other->size);
        out = XBaseMutator::crossover(in_span, other_span, seed, base_options_);
      }
    }

    if (out.empty()) {
      out = XBaseMutator::mutate(in_span, seed, base_options_);
    }

    if (out.empty()) return false;
    inout_sample->Init(reinterpret_cast<const char *>(out.data()), out.size());
    return true;
  }

private:
  MutateOptions base_options_;
  std::uint32_t crossover_percent_ = 25;
  std::size_t mutations_per_round_ = 0;
  std::size_t round_count_ = 0;
};

class JackalopeXBaseMinimizerContext : public MinimizerContext {
public:
  // Stage 0: drop optional slices (inf -> ndx -> mdx -> dbt)
  // Stage 1: trim trailing DBF records
  // Stage 2: trim trailing 512B DBT blocks
  // Stage 3: drop non-essential DBF fields (one by one)
  int stage = 0;
  int step_index = 0;
  int max_steps = 64;
  int steps_done = 0;
};

class JackalopeXBaseMinimizer : public Minimizer {
public:
  explicit JackalopeXBaseMinimizer(std::size_t max_size = (1u << 20))
      : max_size_(max_size) {}

  MinimizerContext *CreateContext(Sample * /*sample*/) override {
    return new JackalopeXBaseMinimizerContext();
  }

  int MinimizeStep(Sample *sample, MinimizerContext *context) override {
    auto *ctx = static_cast<JackalopeXBaseMinimizerContext *>(context);
    if (!sample || !sample->bytes || sample->size == 0 || !ctx) return 0;
    if (ctx->steps_done >= ctx->max_steps) return 0;

    std::span<const std::uint8_t> in_span(
        reinterpret_cast<const std::uint8_t *>(sample->bytes),
        sample->size);
    Bundle b;
    if (!XBaseMutator::parse_bundle(in_span, b)) return 0;

    while (ctx->stage < 4) {
      if (ctx->stage == 0) {
        // Try dropping optional companion slices cleanly
        while (ctx->step_index < 4) {
          int which = ctx->step_index++;
          Bundle cand = b;
          bool changed = false;
          if (which == 0 && !cand.inf.empty()) { cand.inf.clear(); changed = true; }
          else if (which == 1 && !cand.ndx.empty()) { cand.ndx.clear(); changed = true; }
          else if (which == 2 && !cand.mdx.empty()) { cand.mdx.clear(); changed = true; }
          else if (which == 3 && !cand.dbt.empty()) { cand.dbt.clear(); changed = true; }
          if (changed) {
            if (cand.dbt.empty() && cand.mdx.empty() && cand.ndx.empty() && cand.inf.empty()) {
              cand.is_bundle = false;
            }
            auto out = XBaseMutator::serialize_bundle(cand, max_size_);
            if (!out.empty() && out.size() < sample->size) {
              sample->Init(reinterpret_cast<const char *>(out.data()), out.size());
              ++ctx->steps_done;
              return 1;
            }
          }
        }
        ctx->stage = 1;
        ctx->step_index = 0;
      } else if (ctx->stage == 1) {
        // Trim trailing DBF records
        DbfFile dbf;
        if (XBaseMutator::parse_dbf(b.dbf, dbf) && dbf.records.size() > 1 && ctx->step_index == 0) {
          std::size_t new_cnt = dbf.records.size() / 2;
          if (dbf.num_records == dbf.records.size()) {
            dbf.num_records = static_cast<std::uint32_t>(new_cnt);
          }
          dbf.records.resize(new_cnt);
          Bundle cand = b;
          cand.dbf = XBaseMutator::serialize_dbf(dbf, max_size_);
          auto out = XBaseMutator::serialize_bundle(cand, max_size_);
          if (!out.empty() && out.size() < sample->size) {
            sample->Init(reinterpret_cast<const char *>(out.data()), out.size());
            ++ctx->steps_done;
            return 1;
          }
        }
        ctx->stage = 2;
        ctx->step_index = 0;
      } else if (ctx->stage == 2) {
        // Trim trailing 512-byte DBT blocks
        if (b.dbt.size() > 1024 && ctx->step_index == 0) {
          Bundle cand = b;
          std::size_t blocks = cand.dbt.size() / 512;
          std::size_t new_blocks = std::max<std::size_t>(2, blocks / 2);
          cand.dbt.resize(new_blocks * 512);
          auto out = XBaseMutator::serialize_bundle(cand, max_size_);
          if (!out.empty() && out.size() < sample->size) {
            sample->Init(reinterpret_cast<const char *>(out.data()), out.size());
            ++ctx->steps_done;
            return 1;
          }
        }
        ctx->stage = 3;
        ctx->step_index = 0;
      } else if (ctx->stage == 3) {
        // Drop one trailing/non-essential DBF field at a time
        DbfFile dbf;
        if (XBaseMutator::parse_dbf(b.dbf, dbf) && dbf.fields.size() > 1 &&
            static_cast<std::size_t>(ctx->step_index) < dbf.fields.size()) {
          std::size_t drop_idx = dbf.fields.size() - 1 - static_cast<std::size_t>(ctx->step_index);
          ++ctx->step_index;
          std::uint8_t dropped_len = dbf.fields[drop_idx].length;
          std::size_t drop_off = 1;
          for (std::size_t i = 0; i < drop_idx; ++i) drop_off += dbf.fields[i].length;
          dbf.fields.erase(dbf.fields.begin() + static_cast<std::ptrdiff_t>(drop_idx));
          if (dbf.header_bytes >= 64) dbf.header_bytes = static_cast<std::uint16_t>(dbf.header_bytes - 32);
          if (dbf.record_len > dropped_len) dbf.record_len = static_cast<std::uint16_t>(dbf.record_len - dropped_len);
          for (auto &rec : dbf.records) {
            if (drop_off < rec.size()) {
              std::size_t erase_n = std::min<std::size_t>(dropped_len, rec.size() - drop_off);
              rec.erase(rec.begin() + static_cast<std::ptrdiff_t>(drop_off),
                        rec.begin() + static_cast<std::ptrdiff_t>(drop_off + erase_n));
            }
          }
          Bundle cand = b;
          cand.dbf = XBaseMutator::serialize_dbf(dbf, max_size_);
          auto out = XBaseMutator::serialize_bundle(cand, max_size_);
          if (!out.empty() && out.size() < sample->size) {
            sample->Init(reinterpret_cast<const char *>(out.data()), out.size());
            ++ctx->steps_done;
            return 1;
          }
          continue;
        }
        ctx->stage = 4;
      }
    }
    return 0;
  }

  void ReportFail(Sample * /*sample*/, MinimizerContext *context) override {
    auto *ctx = static_cast<JackalopeXBaseMinimizerContext *>(context);
    if (!ctx) return;
    if (ctx->stage == 1 || ctx->stage == 2) {
      // Failed halving records or DBT blocks: advance to next stage
      ctx->step_index = 1;
    }
  }

  void ReportSuccess(Sample * /*sample*/, MinimizerContext *context) override {
    auto *ctx = static_cast<JackalopeXBaseMinimizerContext *>(context);
    if (!ctx) return;
    if (ctx->stage == 3 && ctx->step_index > 0) {
      // Re-try from the new end after successfully dropping a field
      --ctx->step_index;
    }
  }

private:
  std::size_t max_size_;
};

} // namespace xbase
