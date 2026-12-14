#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace xbase {

static constexpr std::uint32_t kBundleMagic = 0x31425841u; // "AXB1" LE

#pragma pack(push, 1)
struct BundleHeader {
  std::uint32_t magic;
  std::uint32_t dbf_size;
  std::uint32_t dbt_size;
  std::uint32_t mdx_size;
  std::uint32_t ndx_size;
  std::uint32_t inf_size;
};
#pragma pack(pop)

enum class FixupMode : std::uint8_t {
  Full = 0,
  Random = 1,
};

struct MutateOptions {
  std::size_t max_size = 1u << 20;
  std::uint32_t min_steps = 1;
  std::uint32_t max_steps = 4;
  FixupMode fixup = FixupMode::Random;
  bool allow_invalid = true;
};

struct FieldDesc {
  char name[11] = {};
  std::uint8_t type = 'C';
  std::uint32_t reserved_addr = 0;
  std::uint8_t length = 10;
  std::uint8_t decimals = 0;
  std::uint8_t reserved_tail[14] = {};
};

struct DbfFile {
  std::uint8_t version = 0x8Bu;
  std::uint8_t last_update[3] = {26, 12, 14};
  std::uint32_t num_records = 0;
  std::uint16_t header_bytes = 33;
  std::uint16_t record_len = 1;
  std::uint8_t reserved_0c[3] = {};
  std::uint8_t encryption_flag = 0;
  std::uint8_t reserved_10[12] = {};
  std::uint8_t table_flags = 0;
  std::uint8_t code_page = 0x03;
  std::uint8_t reserved_1e[2] = {};

  std::vector<FieldDesc> fields;
  std::vector<std::uint8_t> header_extra; // Optional bytes between 0x0D and header_bytes
  std::vector<std::vector<std::uint8_t>> records;
  bool has_eof_marker = true;
};

struct Bundle {
  bool is_bundle = false;
  std::vector<std::uint8_t> dbf;
  std::vector<std::uint8_t> dbt;
  std::vector<std::uint8_t> mdx;
  std::vector<std::uint8_t> ndx;
  std::vector<std::uint8_t> inf;
};

class XBaseMutator {
public:
  static bool parse_bundle(std::span<const std::uint8_t> input, Bundle &out);
  static std::vector<std::uint8_t> serialize_bundle(const Bundle &b, std::size_t max_size);

  static bool parse_dbf(std::span<const std::uint8_t> input, DbfFile &out);
  static std::vector<std::uint8_t> serialize_dbf(const DbfFile &dbf, std::size_t max_size);

  static std::vector<std::uint8_t> mutate(
      std::span<const std::uint8_t> input,
      std::uint64_t seed,
      const MutateOptions &opts = {});

  static std::vector<std::uint8_t> crossover(
      std::span<const std::uint8_t> a,
      std::span<const std::uint8_t> b,
      std::uint64_t seed,
      const MutateOptions &opts = {});
};

} // namespace xbase
