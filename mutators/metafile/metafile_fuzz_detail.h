#pragma once

#include "metafile_fuzz_mutator.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace metafile::detail {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using View = std::span<const Byte>;

constexpr std::uint32_t kPlaceableKey = 0x9AC6CDD7u;
constexpr std::uint32_t kEmfSignature = 0x464D4520u;
constexpr std::uint32_t kPlusSignature = 0x2B464D45u;
constexpr std::uint32_t kGdicSignature = 0x43494447u;
constexpr std::uint32_t kWmfCommentSignature = 0x43464D57u;

constexpr std::uint32_t kEmrHeader = 1u;
constexpr std::uint32_t kEmrEof = 14u;
constexpr std::uint32_t kEmrSaveDc = 33u;
constexpr std::uint32_t kEmrRestoreDc = 34u;
constexpr std::uint32_t kEmrSelectObject = 37u;
constexpr std::uint32_t kEmrDeleteObject = 40u;
constexpr std::uint32_t kEmrBeginPath = 59u;
constexpr std::uint32_t kEmrEndPath = 60u;
constexpr std::uint32_t kEmrAbortPath = 68u;
constexpr std::uint32_t kEmrComment = 70u;

constexpr std::uint16_t kWmfEof = 0x0000u;
constexpr std::uint16_t kWmfSaveDc = 0x001Eu;
constexpr std::uint16_t kWmfRestoreDc = 0x0127u;
constexpr std::uint16_t kWmfSelectObject = 0x012Du;
constexpr std::uint16_t kWmfDeleteObject = 0x01F0u;
constexpr std::uint16_t kWmfEscape = 0x0626u;
constexpr std::uint16_t kWmfEscapeEnhancedMetafile = 0x000Fu;

constexpr std::uint16_t kPlusHeader = 0x4001u;
constexpr std::uint16_t kPlusEof = 0x4002u;
constexpr std::uint16_t kPlusComment = 0x4003u;
constexpr std::uint16_t kPlusGetDc = 0x4004u;
constexpr std::uint16_t kPlusObject = 0x4008u;
constexpr std::uint16_t kPlusSave = 0x4025u;
constexpr std::uint16_t kPlusRestore = 0x4026u;
constexpr std::uint16_t kPlusBeginContainer = 0x4027u;
constexpr std::uint16_t kPlusBeginContainerNoParams = 0x4028u;
constexpr std::uint16_t kPlusEndContainer = 0x4029u;

constexpr std::uint16_t kPlusFlagContinued = 0x8000u;
constexpr std::uint16_t kPlusFlagCompressed = 0x4000u;
constexpr std::uint16_t kPlusFlagRelative = 0x0800u;

constexpr std::array<std::uint8_t, 12> kInteresting8 = {
    0x00u, 0x01u, 0x02u, 0x04u, 0x10u, 0x3Fu, 0x40u, 0x7Eu, 0x7Fu, 0x80u, 0xFEu, 0xFFu
};
constexpr std::array<std::uint16_t, 14> kInteresting16 = {
    0x0000u, 0x0001u, 0x0002u, 0x0004u, 0x0010u, 0x003Fu, 0x0040u,
    0x007Fu, 0x0080u, 0x00FFu, 0x7FFFu, 0x8000u, 0xFFFEu, 0xFFFFu
};
constexpr std::array<std::uint32_t, 18> kInteresting32 = {
    0x00000000u, 0x00000001u, 0x00000002u, 0x00000004u, 0x00000008u, 0x00000010u,
    0x00000040u, 0x00000100u, 0x00007FFFu, 0x00008000u, 0x0000FFFFu, 0x00010000u,
    0x10000000u, 0x7FFFFFFEu, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu
};
// Dimension/size values for bitmaps and surfaces: keep small/medium edges and
// fast-fail overflow sentinels, avoiding the 32K..256M OOM/hang death zone.
constexpr std::array<std::uint16_t, 14> kInterestingDim16 = {
    0x0000u, 0x0001u, 0x0002u, 0x0004u, 0x0008u, 0x0010u, 0x001Fu,
    0x0020u, 0x0040u, 0x007Fu, 0x0080u, 0x00FFu, 0x0100u, 0x0400u
};
constexpr std::array<std::uint32_t, 20> kInterestingDim32 = {
    0x00000000u, 0x00000001u, 0x00000002u, 0x00000004u, 0x00000008u, 0x00000010u,
    0x0000001Fu, 0x00000020u, 0x00000040u, 0x0000007Fu, 0x00000080u, 0x000000FFu,
    0x00000100u, 0x00000200u, 0x00000400u, 0x00000800u,
    0x7FFFFFFEu, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu
};

class Rng {
public:
    explicit Rng(std::uint64_t seed) noexcept
        : state_(seed == 0 ? 0x9E3779B97F4A7C15ull : seed) {}

    std::uint64_t next_u64() noexcept {
        std::uint64_t z = (state_ += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }

    std::uint32_t next_u32() noexcept {
        return static_cast<std::uint32_t>(next_u64());
    }

    std::size_t index(std::size_t bound) noexcept {
        if (bound <= 1) return 0;
        return static_cast<std::size_t>(next_u64() % bound);
    }

    std::size_t range(std::size_t low, std::size_t high) noexcept {
        if (low >= high) return low;
        return low + index(high - low + 1);
    }

    bool chance(std::uint32_t numerator, std::uint32_t denominator) noexcept {
        if (denominator == 0) return false;
        return (next_u64() % denominator) < numerator;
    }

    template<class Container>
    const auto& pick(const Container& items) noexcept {
        return items[index(items.size())];
    }

private:
    std::uint64_t state_;
};

template<class UInt>
UInt read_le(View data, std::size_t offset) noexcept {
    if (offset > data.size() || sizeof(UInt) > data.size() - offset) return 0;
    UInt value = 0;
    for (std::size_t idx = 0; idx < sizeof(UInt); ++idx) {
        value |= static_cast<UInt>(data[offset + idx]) << (8u * idx);
    }
    return value;
}

template<class UInt>
void write_le(Bytes& data, std::size_t offset, UInt value) noexcept {
    if (offset > data.size() || sizeof(UInt) > data.size() - offset) return;
    for (std::size_t idx = 0; idx < sizeof(UInt); ++idx) {
        data[offset + idx] = static_cast<Byte>((value >> (8u * idx)) & 0xFFu);
    }
}

template<class UInt>
void push_le(Bytes& data, UInt value) {
    const std::size_t offset = data.size();
    data.resize(offset + sizeof(UInt));
    write_le<UInt>(data, offset, value);
}

inline void append_bytes(Bytes& dst, View src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

inline void pad_to(Bytes& data, std::size_t alignment) {
    const std::size_t rem = data.size() % alignment;
    if (rem != 0) data.resize(data.size() + (alignment - rem), 0);
}

inline std::uint32_t clamp_u32(std::size_t value) noexcept {
    return value > std::numeric_limits<std::uint32_t>::max()
        ? std::numeric_limits<std::uint32_t>::max()
        : static_cast<std::uint32_t>(value);
}

inline std::uint16_t wmf_word_sum(View data) noexcept {
    std::uint32_t sum = 0;
    for (std::size_t offset = 0; offset + 2 <= data.size(); offset += 2) {
        sum += read_le<std::uint16_t>(data, offset);
    }
    return static_cast<std::uint16_t>(sum & 0xFFFFu);
}

inline std::uint16_t wmf_xor_words(View data, std::uint16_t init = 0u) noexcept {
    std::uint16_t acc = init;
    for (std::size_t offset = 0; offset + 2 <= data.size(); offset += 2) {
        acc ^= read_le<std::uint16_t>(data, offset);
    }
    return acc;
}

enum class ContainerKind {
    Unknown,
    Wmf,
    PlaceableWmf,
    Emf,
};


struct WmfRecord {
    std::uint16_t type = 0;
    std::uint32_t declared_words = 3;
    Bytes payload;
};

struct WmfDoc {
    bool has_placeable = false;
    Bytes placeable_header; // 22 bytes when present
    Bytes header;           // 18 bytes standard WMF header
    std::vector<WmfRecord> records;
    Bytes raw_tail;
};

struct PlusRecord {
    std::uint16_t type = 0;
    std::uint16_t flags = 0;
    std::uint32_t declared_size = 12;
    std::uint32_t declared_data_size = 0;
    Bytes payload;
};

struct EmfRecord {
    std::uint32_t type = 0;
    std::uint32_t declared_size = 8;
    Bytes payload;
    bool is_plus_comment = false;
    std::uint32_t declared_comment_size = 0;
    std::vector<PlusRecord> plus_records;
    Bytes plus_tail;
};

struct EmfDoc {
    std::vector<EmfRecord> records;
    Bytes raw_tail;
};

ContainerKind detect_container(View data) noexcept;
void mutate_bytes_havoc(Bytes& buffer, Rng& rng, std::size_t max_len);
bool is_wmf_create_object(std::uint16_t type) noexcept;
bool is_emf_create_object(std::uint32_t type) noexcept;
bool is_wmf_embedded_emf_escape(const WmfRecord& record) noexcept;
WmfDoc parse_wmf_tolerant(View data, bool placeable);
EmfDoc parse_emf_tolerant(View data);
bool resolve_full_fixup(const MutateOptions& options, Rng& rng) noexcept;
Bytes serialize_wmf(const WmfDoc& doc, bool full_fixup, Rng& rng, std::size_t max_size);
Bytes serialize_emf(const EmfDoc& doc, bool full_fixup, Rng& rng, std::size_t max_size);
void mutate_dib_header_semantic(Bytes& payload, std::size_t dib_offset, Rng& rng, bool allow_invalid);
void mutate_wmf_step(WmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth);
void mutate_emf_step(EmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth);
Bytes mutate_internal(View seed, const MutateOptions& options, Rng& rng, std::uint32_t depth);

} // namespace metafile::detail

namespace metafile {

struct RecordPool::Impl {
    static constexpr std::size_t kMaxWmfRecords = 512;
    static constexpr std::size_t kMaxEmfRecords = 512;
    static constexpr std::size_t kMaxPlusRecords = 512;
    static constexpr std::size_t kMaxRecordPayload = 16384;

    std::vector<detail::WmfRecord> wmf_records;
    std::vector<detail::WmfRecord> wmf_creators;
    std::vector<detail::EmfRecord> emf_records;
    std::vector<detail::EmfRecord> emf_creators;
    std::vector<detail::PlusRecord> plus_records;
    std::vector<detail::PlusRecord> plus_objects;
};

} // namespace metafile
