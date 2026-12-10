#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace metafile {

enum class SampleFormat {
    Unknown,
    Wmf,
    PlaceableWmf,
    Emf,
    EmfPlus,
};

[[nodiscard]] SampleFormat detect_sample_format(std::span<const std::uint8_t> data) noexcept;

class RecordPool {
public:
    RecordPool();
    ~RecordPool();
    RecordPool(RecordPool&&) noexcept;
    RecordPool& operator=(RecordPool&&) noexcept;
    RecordPool(const RecordPool&) = delete;
    RecordPool& operator=(const RecordPool&) = delete;

    void add_sample(std::span<const std::uint8_t> data);

    [[nodiscard]] std::size_t wmf_count() const noexcept;
    [[nodiscard]] std::size_t emf_count() const noexcept;
    [[nodiscard]] std::size_t plus_count() const noexcept;

    struct Impl;
    [[nodiscard]] const Impl* impl() const noexcept { return impl_.get(); }

private:
    std::unique_ptr<Impl> impl_;
};

enum class FixupMode {
    Full,
    Partial,
    Random,
};

struct MutateOptions {
    std::uint64_t rng_seed = 0;
    std::size_t max_size = 1u << 20;
    std::uint32_t min_steps = 1;
    std::uint32_t max_steps = 4;
    FixupMode fixup = FixupMode::Random;
    bool allow_invalid = true;
    std::uint32_t max_recursion_depth = 2;
    const RecordPool* record_pool = nullptr;
};

[[nodiscard]] std::vector<std::uint8_t> mutate_one(
    std::span<const std::uint8_t> seed,
    const MutateOptions& options = {});

[[nodiscard]] std::vector<std::uint8_t> crossover(
    std::span<const std::uint8_t> seed_a,
    std::span<const std::uint8_t> seed_b,
    const MutateOptions& options = {});

class RecordMinimizeSession {
public:
    explicit RecordMinimizeSession(
        std::span<const std::uint8_t> sample,
        std::size_t max_size = 1u << 20);
    ~RecordMinimizeSession();
    RecordMinimizeSession(RecordMinimizeSession&&) noexcept;
    RecordMinimizeSession& operator=(RecordMinimizeSession&&) noexcept;
    RecordMinimizeSession(const RecordMinimizeSession&) = delete;
    RecordMinimizeSession& operator=(const RecordMinimizeSession&) = delete;

    [[nodiscard]] bool is_supported() const noexcept;
    bool next_candidate(std::vector<std::uint8_t>& out);
    void accept();
    void reject();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace metafile
