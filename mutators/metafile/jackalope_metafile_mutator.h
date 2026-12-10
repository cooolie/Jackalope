#pragma once

#include "metafile_fuzz_mutator.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#if !defined(METAFILE_JACKALOPE_STANDALONE) && __has_include("mutator.h")
#include "mutator.h"
#if __has_include("minimizer.h")
#include "minimizer.h"
#define METAFILE_HAS_JACKALOPE_MINIMIZER 1
#endif
#else
#include <cstring>
#include <string>

class Sample {
public:
    char* bytes = nullptr;
    size_t size = 0;
    std::string filename;

    Sample() = default;
    ~Sample() { delete[] bytes; }

    Sample(const Sample&) = delete;
    Sample& operator=(const Sample&) = delete;

    void Init(const char* data, size_t data_size) {
        delete[] bytes;
        bytes = nullptr;
        size = data_size;
        if (data_size > 0) {
            bytes = new char[data_size];
            std::memcpy(bytes, data, data_size);
        }
    }
};

class PRNG {
public:
    virtual ~PRNG() = default;
    virtual uint32_t Rand() = 0;
};

class MutatorSampleContext {
public:
    virtual ~MutatorSampleContext() = default;
};

class Mutator {
public:
    virtual ~Mutator() = default;
    virtual void InitRound(Sample* /*input_sample*/, MutatorSampleContext* /*context*/) {}
    virtual bool Mutate(Sample* inout_sample, PRNG* prng, std::vector<Sample*>& all_samples) = 0;
};
#endif

namespace metafile {

class JackalopeMetafileMutator : public Mutator {
public:
    explicit JackalopeMetafileMutator(
        MutateOptions options = {},
        std::uint32_t crossover_percent = 20,
        std::size_t mutations_per_round = 0) noexcept
        : base_options_(options),
          crossover_percent_(crossover_percent),
          mutations_per_round_(mutations_per_round) {}

    void InitRound(Sample* /*input_sample*/, MutatorSampleContext* /*context*/) override {
        round_count_ = 0;
    }

    bool Mutate(Sample* inout_sample, PRNG* prng, std::vector<Sample*>& all_samples) override {
        if (!inout_sample || !prng) return false;
        if (mutations_per_round_ > 0 && round_count_ >= mutations_per_round_) {
            return false;
        }
        ++round_count_;

        sync_corpus_index(all_samples);

        MutateOptions step_options = base_options_;
        const std::uint64_t hi = static_cast<std::uint64_t>(prng->Rand());
        const std::uint64_t lo = static_cast<std::uint64_t>(prng->Rand());
        step_options.rng_seed = (hi << 32) | lo;
        step_options.record_pool = &pool_;

        const auto seed_a = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(inout_sample->bytes),
            inout_sample->size);

        std::vector<std::uint8_t> mutated;
        const bool do_crossover =
            all_samples.size() > 1 &&
            crossover_percent_ > 0 &&
            (prng->Rand() % 100u) < crossover_percent_;

        if (do_crossover) {
            Sample* partner = pick_format_matched_partner(seed_a, prng, all_samples);
            if (partner && partner->bytes && partner->size > 0) {
                const auto seed_b = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(partner->bytes),
                    partner->size);
                mutated = crossover(seed_a, seed_b, step_options);
            }
        }
        if (mutated.empty()) {
            mutated = mutate_one(seed_a, step_options);
        }
        if (mutated.empty()) return false;

        inout_sample->Init(
            reinterpret_cast<const char*>(mutated.data()),
            mutated.size());
        return true;
    }

private:
    void sync_corpus_index(const std::vector<Sample*>& all_samples) {
        if (all_samples.size() < indexed_count_) {
            indexed_count_ = 0;
            wmf_indices_.clear();
            emf_indices_.clear();
            emfplus_indices_.clear();
        }
        for (; indexed_count_ < all_samples.size(); ++indexed_count_) {
            Sample* s = all_samples[indexed_count_];
            if (!s || !s->bytes || s->size == 0) continue;
            const auto view = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(s->bytes),
                s->size);
            const SampleFormat fmt = detect_sample_format(view);
            switch (fmt) {
            case SampleFormat::Wmf:
            case SampleFormat::PlaceableWmf:
                wmf_indices_.push_back(indexed_count_);
                break;
            case SampleFormat::EmfPlus:
                emfplus_indices_.push_back(indexed_count_);
                break;
            case SampleFormat::Emf:
                emf_indices_.push_back(indexed_count_);
                break;
            default:
                break;
            }
            pool_.add_sample(view);
        }
    }

    Sample* pick_format_matched_partner(
        std::span<const std::uint8_t> seed_a,
        PRNG* prng,
        const std::vector<Sample*>& all_samples) const {
        const SampleFormat fmt = detect_sample_format(seed_a);
        const std::vector<std::size_t>* primary = nullptr;
        const std::vector<std::size_t>* secondary = nullptr;
        switch (fmt) {
        case SampleFormat::Wmf:
        case SampleFormat::PlaceableWmf:
            primary = &wmf_indices_;
            break;
        case SampleFormat::EmfPlus:
            primary = &emfplus_indices_;
            secondary = &emf_indices_;
            break;
        case SampleFormat::Emf:
            primary = &emf_indices_;
            secondary = &emfplus_indices_;
            break;
        default:
            break;
        }
        if (primary && !primary->empty()) {
            const std::size_t idx = (*primary)[prng->Rand() % primary->size()];
            if (idx < all_samples.size()) return all_samples[idx];
        }
        if (secondary && !secondary->empty()) {
            const std::size_t idx = (*secondary)[prng->Rand() % secondary->size()];
            if (idx < all_samples.size()) return all_samples[idx];
        }
        return all_samples[prng->Rand() % all_samples.size()];
    }

    MutateOptions base_options_;
    std::uint32_t crossover_percent_;
    std::size_t mutations_per_round_;
    std::size_t round_count_ = 0;
    std::size_t indexed_count_ = 0;
    std::vector<std::size_t> wmf_indices_;
    std::vector<std::size_t> emf_indices_;
    std::vector<std::size_t> emfplus_indices_;
    RecordPool pool_;
};

#if defined(METAFILE_HAS_JACKALOPE_MINIMIZER)
class JackalopeMetafileMinimizerContext : public MinimizerContext {
public:
    std::unique_ptr<RecordMinimizeSession> session;
    MinimizerContext* fallback_ctx = nullptr;

    ~JackalopeMetafileMinimizerContext() override {
        delete fallback_ctx;
    }
};

class JackalopeMetafileMinimizer : public Minimizer {
public:
    explicit JackalopeMetafileMinimizer(std::size_t max_size = 1u << 20) noexcept
        : max_size_(max_size) {}

    MinimizerContext* CreateContext(Sample* sample) override {
        auto* ctx = new JackalopeMetafileMinimizerContext();
        if (sample && sample->bytes && sample->size > 0) {
            const auto view = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(sample->bytes),
                sample->size);
            auto session = std::make_unique<RecordMinimizeSession>(view, max_size_);
            if (session->is_supported()) {
                ctx->session = std::move(session);
                return ctx;
            }
        }
        ctx->fallback_ctx = fallback_.CreateContext(sample);
        return ctx;
    }

    int MinimizeStep(Sample* sample, MinimizerContext* base_ctx) override {
        auto* ctx = static_cast<JackalopeMetafileMinimizerContext*>(base_ctx);
        if (!ctx || !sample) return 0;
        if (ctx->session) {
            std::vector<std::uint8_t> candidate;
            if (!ctx->session->next_candidate(candidate) || candidate.empty()) {
                return 0;
            }
            sample->Init(reinterpret_cast<const char*>(candidate.data()), candidate.size());
            return 1;
        }
        return fallback_.MinimizeStep(sample, ctx->fallback_ctx);
    }

    void ReportSuccess(Sample* sample, MinimizerContext* base_ctx) override {
        auto* ctx = static_cast<JackalopeMetafileMinimizerContext*>(base_ctx);
        if (!ctx) return;
        if (ctx->session) {
            ctx->session->accept();
        } else {
            fallback_.ReportSuccess(sample, ctx->fallback_ctx);
        }
    }

    void ReportFail(Sample* sample, MinimizerContext* base_ctx) override {
        auto* ctx = static_cast<JackalopeMetafileMinimizerContext*>(base_ctx);
        if (!ctx) return;
        if (ctx->session) {
            ctx->session->reject();
        } else {
            fallback_.ReportFail(sample, ctx->fallback_ctx);
        }
    }

private:
    std::size_t max_size_;
    SimpleTrimmer fallback_;
};
#endif

} // namespace metafile
