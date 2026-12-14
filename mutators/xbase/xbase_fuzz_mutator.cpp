#include "xbase_fuzz_mutator.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>

namespace xbase {
namespace {

struct Rng {
  std::uint64_t state;

  explicit Rng(std::uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ull) {}

  std::uint64_t next_u64() {
    std::uint64_t x = state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state = x;
    return x * 2685821657736338717ull;
  }

  std::uint32_t next_u32() { return static_cast<std::uint32_t>(next_u64()); }

  std::uint32_t uniform(std::uint32_t n) {
    return n ? static_cast<std::uint32_t>(next_u64() % n) : 0u;
  }

  bool chance(std::uint32_t num, std::uint32_t den) {
    return uniform(den) < num;
  }
};

static inline std::uint16_t read_u16_le(const std::uint8_t *p) {
  return static_cast<std::uint16_t>(p[0] | (static_cast<std::uint16_t>(p[1]) << 8));
}

static inline std::uint32_t read_u32_le(const std::uint8_t *p) {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

static inline void write_u16_le(std::uint8_t *p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v & 0xFFu);
  p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
}

static inline void write_u32_le(std::uint8_t *p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v & 0xFFu);
  p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
}

static std::string field_name_str(const FieldDesc &f) {
  std::string s;
  for (int i = 0; i < 11 && f.name[i] != '\0'; ++i) {
    s.push_back(f.name[i]);
  }
  return s;
}

static void set_field_name(FieldDesc &f, const std::string &name) {
  std::memset(f.name, 0, sizeof(f.name));
  std::size_t n = std::min<std::size_t>(name.size(), 10);
  if (n > 0) std::memcpy(f.name, name.data(), n);
}

static std::uint8_t pick_dbf_version(Rng &rng, bool allow_invalid) {
  static constexpr std::uint8_t kValid[] = {0x03, 0x04, 0x83, 0x8B, 0xF5, 0x30, 0x8E};
  if (allow_invalid && rng.chance(1, 10)) {
    static constexpr std::uint8_t kEdge[] = {0x00, 0x02, 0x31, 0x43, 0x87, 0xCB, 0xFF};
    return kEdge[rng.uniform(sizeof(kEdge))];
  }
  return kValid[rng.uniform(sizeof(kValid))];
}

static std::uint8_t pick_field_type(Rng &rng, bool allow_invalid) {
  static constexpr std::uint8_t kTypes[] = {'C', 'N', 'F', 'L', 'D', 'M'};
  if (allow_invalid && rng.chance(1, 16)) {
    static constexpr std::uint8_t kEdge[] = {'B', 'G', 'I', 'T', 'Y', '0', 0x00, 0xFF};
    return kEdge[rng.uniform(sizeof(kEdge))];
  }
  return kTypes[rng.uniform(sizeof(kTypes))];
}

static std::uint8_t default_len_for_type(std::uint8_t t, Rng &rng) {
  switch (t) {
    case 'L': return 1;
    case 'D': return 8;
    case 'M': return 10;
    case 'N':
    case 'F': return static_cast<std::uint8_t>(4 + rng.uniform(13));
    case 'C':
    default:  return static_cast<std::uint8_t>(1 + rng.uniform(32));
  }
}

static std::uint8_t pick_edge_field_len(std::uint8_t t, Rng &rng, bool allow_invalid) {
  if (!allow_invalid) return default_len_for_type(t, rng);
  static constexpr std::uint8_t kEdge[] = {0, 1, 2, 7, 8, 9, 10, 11, 16, 32, 64, 127, 128, 254, 255};
  return kEdge[rng.uniform(sizeof(kEdge))];
}

static std::uint32_t sum_field_lengths(const DbfFile &dbf) {
  std::uint32_t total = 1; // 1-byte record deletion marker
  for (const auto &f : dbf.fields) {
    total += f.length;
  }
  return total;
}

static void fill_field_in_record(std::vector<std::uint8_t> &rec, std::size_t off, const FieldDesc &f, Rng &rng) {
  if (off >= rec.size() || f.length == 0) return;
  const std::size_t len = std::min<std::size_t>(f.length, rec.size() - off);
  std::memset(rec.data() + off, ' ', len);

  switch (f.type) {
    case 'L': {
      static constexpr char kLogicals[] = {'T', 'F', 'Y', 'N', 't', 'f', '?', ' '};
      rec[off] = static_cast<std::uint8_t>(kLogicals[rng.uniform(sizeof(kLogicals))]);
      break;
    }
    case 'D': {
      static const char kDate[] = "20261214";
      std::memcpy(rec.data() + off, kDate, std::min<std::size_t>(len, 8));
      break;
    }
    case 'M': {
      static const char *kMemoPtrs[] = {
          "         1", "         2", "0000000001", "          ", "0000000000", "       255", "9999999999"
      };
      const char *ptr = kMemoPtrs[rng.uniform(sizeof(kMemoPtrs) / sizeof(kMemoPtrs[0]))];
      std::size_t plen = std::strlen(ptr);
      if (len >= plen) {
        std::memcpy(rec.data() + off + (len - plen), ptr, plen);
      } else {
        std::memcpy(rec.data() + off, ptr + (plen - len), len);
      }
      break;
    }
    case 'N':
    case 'F': {
      char num[32];
      std::snprintf(num, sizeof(num), "%u", rng.uniform(10000));
      std::size_t nlen = std::strlen(num);
      std::size_t copy_n = std::min<std::size_t>(len, nlen);
      std::memcpy(rec.data() + off + (len - copy_n), num + (nlen - copy_n), copy_n);
      break;
    }
    case 'C':
    default: {
      for (std::size_t i = 0; i < len; ++i) {
        rec[off + i] = static_cast<std::uint8_t>('A' + rng.uniform(26));
      }
      break;
    }
  }
}

static std::vector<std::uint8_t> make_record(const DbfFile &dbf, Rng &rng) {
  std::uint32_t rlen = dbf.record_len ? dbf.record_len : sum_field_lengths(dbf);
  rlen = std::clamp<std::uint32_t>(rlen, 1u, 4096u);
  std::vector<std::uint8_t> rec(rlen, ' ');
  rec[0] = rng.chance(1, 8) ? '*' : ' ';
  std::size_t off = 1;
  for (const auto &f : dbf.fields) {
    fill_field_in_record(rec, off, f, rng);
    off += f.length;
    if (off >= rec.size()) break;
  }
  return rec;
}

static void sync_dbf_invariants(DbfFile &dbf, bool has_mdx, bool strict) {
  if (dbf.fields.empty()) {
    FieldDesc f;
    set_field_name(f, "C1");
    f.type = 'C';
    f.length = 8;
    dbf.fields.push_back(f);
  }
  const std::uint32_t exact_hdr = static_cast<std::uint32_t>(32u + dbf.fields.size() * 32u + 1u + dbf.header_extra.size());
  const std::uint32_t exact_rec = sum_field_lengths(dbf);

  if (strict) {
    dbf.encryption_flag = 0;
    dbf.header_bytes = static_cast<std::uint16_t>(std::min<std::uint32_t>(exact_hdr, 0xFFFFu));
    dbf.record_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(exact_rec, 1u, 0xFFFFu));
    dbf.num_records = static_cast<std::uint32_t>(dbf.records.size());
    if (has_mdx) {
      dbf.table_flags |= 0x01u;
    } else {
      dbf.table_flags &= static_cast<std::uint8_t>(~0x01u);
    }
    bool has_memo = false;
    for (const auto &f : dbf.fields) {
      if (f.type == 'M') {
        has_memo = true;
        break;
      }
    }
    if (has_memo && (dbf.version & 0x80u) == 0 && dbf.version != 0xF5u && dbf.version != 0x30u) {
      dbf.version = 0x8Bu;
    }
    for (auto &rec : dbf.records) {
      rec.resize(dbf.record_len, ' ');
    }
  }
}

static void mutate_dbf(DbfFile &dbf, bool has_mdx, Rng &rng, const MutateOptions &opts) {
  const bool allow_inv = opts.allow_invalid && (opts.fixup == FixupMode::Random);
  bool keep_perturbed_header = false;

  switch (rng.uniform(12)) {
    case 0: { // Mutate version byte
      dbf.version = pick_dbf_version(rng, allow_inv);
      break;
    }
    case 1: { // Add a new field descriptor
      if (dbf.fields.size() < 48) {
        FieldDesc f;
        char nm[16];
        std::snprintf(nm, sizeof(nm), "F%u", static_cast<unsigned>(dbf.fields.size() + 1 + rng.uniform(100)));
        set_field_name(f, nm);
        f.type = pick_field_type(rng, allow_inv);
        f.length = allow_inv && rng.chance(1, 4)
                       ? pick_edge_field_len(f.type, rng, true)
                       : default_len_for_type(f.type, rng);
        f.decimals = (f.type == 'N' || f.type == 'F') ? static_cast<std::uint8_t>(rng.uniform(4)) : 0;
        std::size_t pos = rng.uniform(static_cast<std::uint32_t>(dbf.fields.size() + 1));
        dbf.fields.insert(dbf.fields.begin() + static_cast<std::ptrdiff_t>(pos), f);
      }
      break;
    }
    case 2: { // Delete a field descriptor
      if (dbf.fields.size() > 1) {
        std::size_t idx = rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()));
        dbf.fields.erase(dbf.fields.begin() + static_cast<std::ptrdiff_t>(idx));
      }
      break;
    }
    case 3: { // Reorder / swap two fields (e.g. moving Memo/Logical to record end)
      if (dbf.fields.size() >= 2) {
        std::size_t a = rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()));
        std::size_t b = rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()));
        std::swap(dbf.fields[a], dbf.fields[b]);
      }
      break;
    }
    case 4: { // Mutate an existing field's type / length / decimals
      if (!dbf.fields.empty()) {
        auto &f = dbf.fields[rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()))];
        switch (rng.uniform(3)) {
          case 0:
            f.type = pick_field_type(rng, allow_inv);
            if (!allow_inv || rng.chance(2, 3)) {
              f.length = default_len_for_type(f.type, rng);
            }
            break;
          case 1:
            f.length = pick_edge_field_len(f.type, rng, allow_inv);
            break;
          case 2:
            f.decimals = static_cast<std::uint8_t>(rng.uniform(allow_inv ? 32 : 6));
            break;
        }
      }
      break;
    }
    case 5: { // Boundary perturbation of record_len / header_bytes (when allow_invalid)
      std::uint32_t sum = sum_field_lengths(dbf);
      if (allow_inv) {
        static constexpr int kDeltas[] = {-16, -10, -9, -2, -1, 0, 1, 2, 9, 10, 16, 256, 1024};
        int d = kDeltas[rng.uniform(sizeof(kDeltas) / sizeof(kDeltas[0]))];
        int nr = static_cast<int>(sum) + d;
        if (nr < 1) nr = 1;
        if (nr > 0xFFFF) nr = 0xFFFF;
        dbf.record_len = static_cast<std::uint16_t>(nr);
        if (rng.chance(1, 3)) {
          std::uint32_t eh = static_cast<std::uint32_t>(32u + dbf.fields.size() * 32u + 1u);
          int nh = static_cast<int>(eh) + kDeltas[rng.uniform(sizeof(kDeltas) / sizeof(kDeltas[0]))];
          dbf.header_bytes = static_cast<std::uint16_t>(std::clamp(nh, 32, 0xFFFF));
        }
        keep_perturbed_header = true;
      } else {
        dbf.record_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(sum, 1u, 0xFFFFu));
      }
      break;
    }
    case 6: { // Add a synthesized record
      if (dbf.records.size() < 32) {
        dbf.records.push_back(make_record(dbf, rng));
      }
      break;
    }
    case 7: { // Delete or duplicate a record
      if (!dbf.records.empty()) {
        std::size_t idx = rng.uniform(static_cast<std::uint32_t>(dbf.records.size()));
        if (rng.chance(1, 2) && dbf.records.size() < 32) {
          dbf.records.push_back(dbf.records[idx]);
        } else {
          dbf.records.erase(dbf.records.begin() + static_cast<std::ptrdiff_t>(idx));
        }
      }
      break;
    }
    case 8: { // Mutate field contents inside an existing record
      if (!dbf.records.empty() && !dbf.fields.empty()) {
        auto &rec = dbf.records[rng.uniform(static_cast<std::uint32_t>(dbf.records.size()))];
        std::size_t target = rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()));
        std::size_t off = 1;
        for (std::size_t i = 0; i < target; ++i) off += dbf.fields[i].length;
        fill_field_in_record(rec, off, dbf.fields[target], rng);
      }
      break;
    }
    case 9: { // Toggle record delete marker or EOF marker
      if (!dbf.records.empty() && !dbf.records[0].empty()) {
        auto &rec = dbf.records[rng.uniform(static_cast<std::uint32_t>(dbf.records.size()))];
        rec[0] = (rec[0] == '*') ? ' ' : '*';
      } else {
        dbf.has_eof_marker = !dbf.has_eof_marker;
      }
      break;
    }
    case 10: { // Mutate num_records header count (shield #170: keep <= 256, no 0x80000000+ signed underflow) or code_page
      if (allow_inv && rng.chance(1, 2)) {
        static constexpr std::uint32_t kCounts[] = {
            0u, 1u, 2u, 4u, 8u, 16u, 64u, 128u, 255u
        };
        dbf.num_records = kCounts[rng.uniform(sizeof(kCounts) / sizeof(kCounts[0]))];
        keep_perturbed_header = true;
      } else {
        static constexpr std::uint8_t kCps[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x64, 0xC8};
        dbf.code_page = kCps[rng.uniform(sizeof(kCps))];
      }
      break;
    }
    case 11: { // Flip a byte in record payload
      if (!dbf.records.empty()) {
        auto &rec = dbf.records[rng.uniform(static_cast<std::uint32_t>(dbf.records.size()))];
        if (!rec.empty()) {
          std::size_t pos = rng.uniform(static_cast<std::uint32_t>(rec.size()));
          rec[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
        }
      }
      break;
    }
  }

  // Decide whether to restore invariants after this step
  const bool do_strict = (opts.fixup == FixupMode::Full) || !allow_inv || (!keep_perturbed_header && rng.chance(3, 4));
  sync_dbf_invariants(dbf, has_mdx, do_strict);
}

static void ensure_minimal_dbt(std::vector<std::uint8_t> &dbt) {
  if (dbt.size() < 512) {
    dbt.assign(512, 0);
    dbt[0] = 1;     // next free block = 1
    dbt[0x14] = 0;  // block size = 512 LE
    dbt[0x15] = 2;
  }
}

static void mutate_dbt(std::vector<std::uint8_t> &dbt, Rng &rng, const MutateOptions &opts) {
  ensure_minimal_dbt(dbt);
  const bool allow_inv = opts.allow_invalid && (opts.fixup == FixupMode::Random);

  switch (rng.uniform(5)) {
    case 0: { // Mutate next-free-block counter in header
      static constexpr std::uint32_t kNext[] = {0, 1, 2, 3, 4, 16, 0xFFFFu};
      std::uint32_t v = kNext[rng.uniform(allow_inv ? 7u : 5u)];
      write_u32_le(dbt.data(), v);
      break;
    }
    case 1: { // Mutate dBase IV block size at +0x14
      static constexpr std::uint16_t kBlkSizes[] = {512, 1024, 64, 128, 256, 0};
      std::uint16_t bs = kBlkSizes[rng.uniform(allow_inv ? 6u : 2u)];
      write_u16_le(dbt.data() + 0x14, bs);
      break;
    }
    case 2: { // Append a memo block (dBase IV header FF FF 08 00 + length + ASCII payload)
      if (dbt.size() + 512 <= opts.max_size && dbt.size() < 16384) {
        std::size_t base = dbt.size();
        dbt.resize(base + 512, 0);
        dbt[base + 0] = 0xFF;
        dbt[base + 1] = 0xFF;
        dbt[base + 2] = 0x08;
        dbt[base + 3] = 0x00;
        std::uint32_t plen = 8 + rng.uniform(allow_inv ? 600u : 200u);
        write_u32_le(dbt.data() + base + 4, plen);
        for (std::size_t i = 8; i < 512; ++i) {
          dbt[base + i] = static_cast<std::uint8_t>('a' + rng.uniform(26));
        }
        write_u32_le(dbt.data(), static_cast<std::uint32_t>(dbt.size() / 512));
      }
      break;
    }
    case 3: { // Mutate block length header of block 1 (offset 512)
      if (dbt.size() >= 520) {
        static constexpr std::uint32_t kLens[] = {0, 1, 8, 16, 255, 512, 1024, 0xFFFFu};
        write_u32_le(dbt.data() + 516, kLens[rng.uniform(allow_inv ? 8u : 6u)]);
      }
      break;
    }
    case 4: { // Flip a byte in DBT data region (after header)
      if (dbt.size() > 32) {
        std::size_t pos = 32 + rng.uniform(static_cast<std::uint32_t>(dbt.size() - 32));
        dbt[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
      }
      break;
    }
  }
}

static std::string build_xbase_expr(const DbfFile &dbf, Rng &rng, std::uint8_t &out_key_type, std::uint16_t &out_key_len) {
  if (dbf.fields.empty()) {
    out_key_type = 'C';
    out_key_len = 8;
    return "C1";
  }

  const auto &f = dbf.fields[rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()))];
  std::string name = field_name_str(f);
  if (name.empty()) name = "C1";

  // Find a second field of same type (and a logical field if present)
  std::string name2 = name;
  std::uint16_t len2 = f.length;
  std::string logic_name;
  for (const auto &other : dbf.fields) {
    std::string oname = field_name_str(other);
    if (other.type == 'L' && !oname.empty() && logic_name.empty()) {
      logic_name = oname;
    }
    if (other.type == f.type && oname != name && !oname.empty()) {
      name2 = oname;
      len2 = other.length;
    }
  }

  switch (f.type) {
    case 'L': {
      out_key_type = 'L';
      out_key_len = 1;
      switch (rng.uniform(4)) {
        case 0: return name;
        case 1: return ".NOT." + name;
        case 2: return "(" + name + ".AND." + name2 + ")";
        case 3:
        default:
          out_key_type = 'C';
          out_key_len = 1;
          return "IIF(" + name + ",'T','F')";
      }
    }
    case 'N':
    case 'F': {
      switch (rng.uniform(5)) {
        case 0:
          out_key_type = 'N';
          out_key_len = 8;
          return name;
        case 1:
          out_key_type = 'N';
          out_key_len = 8;
          return name + "+" + name2;
        case 2:
          out_key_type = 'N';
          out_key_len = 8;
          return "(" + name + "-" + name2 + ")";
        case 3:
          out_key_type = 'C';
          out_key_len = 10;
          return "STR(" + name + ",10)";
        case 4:
        default:
          out_key_type = 'C';
          out_key_len = 10;
          return "LTRIM(STR(" + name + "))";
      }
    }
    case 'D': {
      switch (rng.uniform(3)) {
        case 0:
          out_key_type = 'D';
          out_key_len = 8;
          return name;
        case 1:
          out_key_type = 'C';
          out_key_len = 8;
          return "DTOS(" + name + ")";
        case 2:
        default:
          out_key_type = 'C';
          out_key_len = 8;
          return "DTOC(" + name + ")";
      }
    }
    case 'C':
    default: {
      out_key_type = 'C';
      switch (rng.uniform(9)) {
        case 0: {
          // Multi-term repeated '+' concatenation up to 219 bytes
          static constexpr std::uint32_t kReps[] = {2, 4, 8, 16, 32, 64, 129};
          std::uint32_t reps = kReps[rng.uniform(sizeof(kReps) / sizeof(kReps[0]))];
          std::string expr = name;
          for (std::uint32_t r = 1; r < reps; ++r) {
            if (expr.size() + 1 + name.size() >= 219) break;
            expr.push_back('+');
            expr += name;
          }
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length * reps, 1u, 255u));
          return expr;
        }
        case 1:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length + len2, 1u, 100u));
          return name + "+" + name2;
        case 2:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return "UPPER(" + name + ")";
        case 3:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return "LOWER(" + name + ")";
        case 4:
          out_key_len = 4;
          return "LEFT(" + name + ",4)";
        case 5:
          out_key_len = 4;
          return "SUBSTR(" + name + ",1,4)";
        case 6:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return "RTRIM(" + name + ")";
        case 7:
          if (!logic_name.empty()) {
            out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
            return "IIF(" + logic_name + "," + name + "," + name2 + ")";
          }
          out_key_type = 'N';
          out_key_len = 8;
          return "VAL(" + name + ")";
        case 8:
        default:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return name;
      }
    }
  }
}

static void mutate_mdx(std::vector<std::uint8_t> &mdx, const DbfFile &dbf, Rng &rng, const MutateOptions &opts) {
  if (mdx.size() < 0x1000) return;
  const bool allow_inv = opts.allow_invalid && (opts.fixup == FixupMode::Random);

  // Discover candidate tag header pages (>= 0x800, 512-byte aligned, plausible key type at +0x09)
  std::vector<std::size_t> tag_pages;
  for (std::size_t off = 0x800; off + 0x200 <= mdx.size(); off += 0x200) {
    std::uint8_t kt = mdx[off + 0x09];
    if ((kt == 'C' || kt == 'N' || kt == 'D' || kt == 'L') && mdx[off + 0x18] >= 0x20 && mdx[off + 0x18] < 0x7F) {
      tag_pages.push_back(off);
    }
  }

  switch (rng.uniform(7)) {
    case 0:
    case 1: { // Rewrite an MDX tag expression using actual DBF fields
      if (!tag_pages.empty()) {
        std::size_t page = tag_pages[rng.uniform(static_cast<std::uint32_t>(tag_pages.size()))];
        std::uint8_t kt = 'C';
        std::uint16_t kl = 8;
        std::string expr = build_xbase_expr(dbf, rng, kt, kl);
        std::memset(mdx.data() + page + 0x18, 0, 220);
        std::size_t copy_n = std::min<std::size_t>(expr.size(), 219);
        std::memcpy(mdx.data() + page + 0x18, expr.data(), copy_n);
        mdx[page + 0x09] = kt;
        write_u16_le(mdx.data() + page + 0x0C, kl);
        // Key record length = (4 + kl) rounded up to 4-byte boundary
        std::uint16_t rec_len = static_cast<std::uint16_t>(((4u + kl + 3u) / 4u) * 4u);
        write_u16_le(mdx.data() + page + 0x12, rec_len);
      }
      break;
    }
    case 2: { // Perturb tag key length / max keys per page
      if (!tag_pages.empty() && allow_inv) {
        std::size_t page = tag_pages[rng.uniform(static_cast<std::uint32_t>(tag_pages.size()))];
        static constexpr std::uint16_t kVals[] = {0, 1, 2, 8, 12, 64, 100, 255};
        std::uint16_t kl = kVals[rng.uniform(sizeof(kVals) / sizeof(kVals[0]))];
        write_u16_le(mdx.data() + page + 0x0C, kl);
        if (rng.chance(1, 2)) {
          write_u16_le(mdx.data() + page + 0x0E, kVals[rng.uniform(sizeof(kVals) / sizeof(kVals[0]))]);
        }
      }
      break;
    }
    case 3:
    case 4: { // Mutate MDX tag-directory page (0x200..0x3FF): signed child/link indices
      if (allow_inv && mdx.size() >= 0x400) {
        static constexpr std::uint8_t kEdgeBytes[] = {0x00, 0x01, 0x02, 0x2F, 0x7F, 0x80, 0x81, 0xFE, 0xFF};
        std::uint8_t val = kEdgeBytes[rng.uniform(sizeof(kEdgeBytes))];
        if (rng.chance(1, 2)) {
          // Targeted tag-directory slot metadata bytes (header +0x11, and tag entries at +0x20 + k*0x20 + 0x10..0x13)
          std::uint32_t slot = rng.uniform(12);
          std::size_t off = (slot == 0)
                                ? 0x211u
                                : (0x200u + static_cast<std::size_t>(slot) * 0x20u + 0x10u + rng.uniform(4));
          if (off < 0x400u) mdx[off] = val;
        } else {
          std::size_t pos = 0x200u + rng.uniform(0x200u);
          mdx[pos] = val;
        }
      }
      break;
    }
    case 5: { // Mutate MDX B-tree leaf/node page header (entry_count / sibling links) or payload (>= 0xC00)
      if (mdx.size() > 0xC00) {
        if (allow_inv && rng.chance(1, 2)) {
          std::size_t num_pages = mdx.size() / 512;
          std::size_t p_idx = 6 + rng.uniform(static_cast<std::uint32_t>(std::max<std::size_t>(1, num_pages - 6)));
          if (p_idx * 512 + 12 <= mdx.size()) {
            static constexpr std::uint32_t kVals[] = {0, 1, 2, 4, 8, 16, 32};
            std::size_t off = p_idx * 512 + (rng.uniform(3) * 4);
            write_u32_le(mdx.data() + off, kVals[rng.uniform(sizeof(kVals) / sizeof(kVals[0]))]);
          }
        } else {
          std::size_t pos = 0xC00 + rng.uniform(static_cast<std::uint32_t>(mdx.size() - 0xC00));
          mdx[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
        }
      }
      break;
    }
    case 6: { // Mutate MDX file header metadata (0x000..0x03F: block_size, tag_count, free_page)
      if (allow_inv && mdx.size() >= 0x40) {
        static constexpr std::size_t kHdrOffs[] = {0x14, 0x18, 0x1C, 0x20, 0x24, 0x28};
        std::size_t off = kHdrOffs[rng.uniform(sizeof(kHdrOffs) / sizeof(kHdrOffs[0]))];
        static constexpr std::uint32_t kVals[] = {0, 1, 2, 4, 8, 47, 48, 0xFFu};
        write_u32_le(mdx.data() + off, kVals[rng.uniform(sizeof(kVals) / sizeof(kVals[0]))]);
      }
      break;
    }
  }
}

static void sync_dbf_dbt_memo_link(DbfFile &dbf, std::vector<std::uint8_t> &dbt, Rng &rng, const MutateOptions &opts) {
  ensure_minimal_dbt(dbt);
  std::size_t memo_off = 1;
  int memo_idx = -1;
  for (std::size_t i = 0; i < dbf.fields.size(); ++i) {
    if (dbf.fields[i].type == 'M') {
      memo_idx = static_cast<int>(i);
      break;
    }
    memo_off += dbf.fields[i].length;
  }
  if (memo_idx < 0 || dbf.records.empty()) return;

  // Ensure at least 2 blocks exist and point a DBF record's 10-byte Memo field to a valid DBT block
  if (dbt.size() < 1024 && dbt.size() + 512 <= opts.max_size) {
    std::size_t base = dbt.size();
    dbt.resize(base + 512, 0);
    dbt[base + 0] = 0xFF;
    dbt[base + 1] = 0xFF;
    dbt[base + 2] = 0x08;
    dbt[base + 3] = 0x00;
    write_u32_le(dbt.data() + base + 4, 32);
    std::memset(dbt.data() + base + 8, 'M', 32);
    write_u32_le(dbt.data(), static_cast<std::uint32_t>(dbt.size() / 512));
  }
  std::uint32_t total_blocks = static_cast<std::uint32_t>(dbt.size() / 512);
  if (total_blocks <= 1) return;
  std::uint32_t blk_no = 1u + rng.uniform(total_blocks - 1u);

  auto &rec = dbf.records[rng.uniform(static_cast<std::uint32_t>(dbf.records.size()))];
  std::size_t flen = dbf.fields[memo_idx].length;
  if (memo_off < rec.size() && flen > 0) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%10u", blk_no);
    std::size_t avail = std::min<std::size_t>(flen, rec.size() - memo_off);
    std::size_t copy_n = std::min<std::size_t>(avail, 10u);
    std::memcpy(rec.data() + memo_off + (avail - copy_n), buf + (10u - copy_n), copy_n);
  }
}

static std::string build_ndx_expr(const DbfFile &dbf, Rng &rng, std::uint8_t &out_key_type, std::uint16_t &out_key_len) {
  if (dbf.fields.empty()) {
    out_key_type = 'C';
    out_key_len = 8;
    return "A";
  }

  const auto &f = dbf.fields[rng.uniform(static_cast<std::uint32_t>(dbf.fields.size()))];
  std::string name = field_name_str(f);
  if (name.empty()) name = "A";

  std::string name2 = name;
  std::uint16_t len2 = f.length;
  for (const auto &other : dbf.fields) {
    std::string oname = field_name_str(other);
    if (other.type == f.type && !oname.empty() && oname != name) {
      name2 = oname;
      len2 = other.length;
      break;
    }
  }

  switch (f.type) {
    case 'N':
    case 'F':
      if (rng.chance(1, 3)) {
        out_key_type = 'C';
        out_key_len = 10;
        return "STR(" + name + ",10)";
      }
      out_key_type = 'N';
      out_key_len = 8;
      return rng.chance(1, 2) ? name : (name + "+" + name2);
    case 'D':
      if (rng.chance(1, 2)) {
        out_key_type = 'C';
        out_key_len = 8;
        return "DTOC(" + name + ")";
      }
      out_key_type = 'D';
      out_key_len = 8;
      return name;
    case 'C':
    default: {
      out_key_type = 'C';
      switch (rng.uniform(5)) {
        case 0: {
          static constexpr std::uint32_t kReps[] = {2, 4, 8, 16, 32, 64, 129};
          std::uint32_t reps = kReps[rng.uniform(sizeof(kReps) / sizeof(kReps[0]))];
          std::string expr = name;
          for (std::uint32_t r = 1; r < reps; ++r) {
            if (expr.size() + 1 + name.size() >= 219) break;
            expr.push_back('+');
            expr += name;
          }
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length * reps, 1u, 100u));
          return expr;
        }
        case 1:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length + len2, 1u, 100u));
          return name + "+" + name2;
        case 2:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return "UPPER(" + name + ")";
        case 3:
          out_key_len = 4;
          return "SUBSTR(" + name + ",1,4)";
        case 4:
        default:
          out_key_len = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(f.length, 1u, 100u));
          return name;
      }
    }
  }
}

static void mutate_ndx(std::vector<std::uint8_t> &ndx, const DbfFile &dbf, Rng &rng, const MutateOptions &opts) {
  if (ndx.size() < 512) return;
  const bool allow_inv = opts.allow_invalid && (opts.fixup == FixupMode::Random);

  switch (rng.uniform(4)) {
    case 0: { // Rewrite NDX key expression using dBase III compatible forms
      std::uint8_t kt = 'C';
      std::uint16_t kl = 8;
      std::string expr = build_ndx_expr(dbf, rng, kt, kl);
      std::memset(ndx.data() + 0x18, 0, 220);
      std::size_t copy_n = std::min<std::size_t>(expr.size(), 219);
      std::memcpy(ndx.data() + 0x18, expr.data(), copy_n);
      write_u16_le(ndx.data() + 0x0C, kl);
      write_u16_le(ndx.data() + 0x10, (kt == 'N' || kt == 'D') ? 1u : 0u);
      std::uint16_t rec_len = static_cast<std::uint16_t>(((8u + kl + 3u) / 4u) * 4u);
      write_u16_le(ndx.data() + 0x12, rec_len);
      // Keep max_keys_per_page >= 4 to prevent 1-key B-tree split infinite loops
      std::uint16_t maxk = static_cast<std::uint16_t>(std::clamp<std::uint32_t>(504u / std::max<std::uint16_t>(rec_len, 12u), 4u, 60u));
      write_u16_le(ndx.data() + 0x0E, maxk);
      break;
    }
    case 1: { // Perturb NDX header key_len / max_keys / slot_size (keep max_keys >= 4, key_len <= 100)
      if (allow_inv) {
        std::uint32_t which = rng.uniform(3);
        if (which == 0) {
          static constexpr std::uint16_t kLens[] = {1, 2, 4, 8, 10, 12, 16, 24, 32, 64, 100};
          write_u16_le(ndx.data() + 0x0Cu, kLens[rng.uniform(sizeof(kLens) / sizeof(kLens[0]))]);
        } else if (which == 1) {
          static constexpr std::uint16_t kMaxK[] = {4, 6, 8, 12, 16, 20, 32, 48};
          write_u16_le(ndx.data() + 0x0Eu, kMaxK[rng.uniform(sizeof(kMaxK) / sizeof(kMaxK[0]))]);
        } else {
          static constexpr std::uint16_t kSlots[] = {12, 16, 18, 20, 24, 36, 48, 64, 108};
          write_u16_le(ndx.data() + 0x12u, kSlots[rng.uniform(sizeof(kSlots) / sizeof(kSlots[0]))]);
        }
      }
      break;
    }
    case 2: { // Mutate NDX B-tree leaf/node page entry_count & entry metadata (>= 0x200)
      if (allow_inv && ndx.size() >= 1024) {
        std::size_t num_pages = ndx.size() / 512;
        std::size_t page_idx = 1 + rng.uniform(static_cast<std::uint32_t>(num_pages - 1));
        std::size_t page_base = page_idx * 512;
        if (rng.chance(1, 2)) {
          static constexpr std::uint32_t kEntryCounts[] = {0, 1, 2, 3, 4, 8, 16, 32};
          write_u32_le(ndx.data() + page_base, kEntryCounts[rng.uniform(sizeof(kEntryCounts) / sizeof(kEntryCounts[0]))]);
        } else {
          std::size_t pos = page_base + 4 + rng.uniform(508);
          ndx[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
        }
      }
      break;
    }
    case 3: { // Flip a byte in NDX payload
      if (allow_inv && ndx.size() > 24) {
        std::size_t pos = 0x18 + rng.uniform(static_cast<std::uint32_t>(ndx.size() - 0x18));
        ndx[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
      }
      break;
    }
  }
}

} // namespace

bool XBaseMutator::parse_bundle(std::span<const std::uint8_t> input, Bundle &out) {
  out = {};
  if (input.empty()) return false;

  if (input.size() >= sizeof(BundleHeader) &&
      std::memcmp(input.data(), &kBundleMagic, 4) == 0) {
    BundleHeader hdr = {};
    std::memcpy(&hdr, input.data(), sizeof(hdr));
    out.is_bundle = true;

    std::size_t off = sizeof(BundleHeader);
    auto take = [&](std::uint32_t sz, std::vector<std::uint8_t> &dst) {
      if (sz == 0 || off >= input.size()) return;
      std::size_t n = std::min<std::size_t>(sz, input.size() - off);
      dst.assign(input.data() + off, input.data() + off + n);
      off += n;
    };

    take(hdr.dbf_size, out.dbf);
    take(hdr.dbt_size, out.dbt);
    take(hdr.mdx_size, out.mdx);
    take(hdr.ndx_size, out.ndx);
    take(hdr.inf_size, out.inf);
    return !out.dbf.empty();
  }

  out.is_bundle = false;
  out.dbf.assign(input.begin(), input.end());
  return true;
}

std::vector<std::uint8_t> XBaseMutator::serialize_bundle(const Bundle &b, std::size_t max_size) {
  if (!b.is_bundle && b.dbt.empty() && b.mdx.empty() && b.ndx.empty() && b.inf.empty()) {
    std::size_t n = std::min(b.dbf.size(), max_size);
    return std::vector<std::uint8_t>(b.dbf.begin(), b.dbf.begin() + static_cast<std::ptrdiff_t>(n));
  }

  std::size_t budget = (max_size > sizeof(BundleHeader)) ? (max_size - sizeof(BundleHeader)) : 0;
  auto clamp_sz = [&](const std::vector<std::uint8_t> &v) -> std::uint32_t {
    std::size_t take = std::min(v.size(), budget);
    budget -= take;
    return static_cast<std::uint32_t>(take);
  };

  BundleHeader hdr = {};
  hdr.magic = kBundleMagic;
  hdr.dbf_size = clamp_sz(b.dbf);
  hdr.dbt_size = clamp_sz(b.dbt);
  hdr.mdx_size = clamp_sz(b.mdx);
  hdr.ndx_size = clamp_sz(b.ndx);
  hdr.inf_size = clamp_sz(b.inf);

  std::size_t total = sizeof(hdr) + hdr.dbf_size + hdr.dbt_size + hdr.mdx_size + hdr.ndx_size + hdr.inf_size;
  std::vector<std::uint8_t> out(total);
  std::size_t off = 0;
  std::memcpy(out.data() + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
  if (hdr.dbf_size) { std::memcpy(out.data() + off, b.dbf.data(), hdr.dbf_size); off += hdr.dbf_size; }
  if (hdr.dbt_size) { std::memcpy(out.data() + off, b.dbt.data(), hdr.dbt_size); off += hdr.dbt_size; }
  if (hdr.mdx_size) { std::memcpy(out.data() + off, b.mdx.data(), hdr.mdx_size); off += hdr.mdx_size; }
  if (hdr.ndx_size) { std::memcpy(out.data() + off, b.ndx.data(), hdr.ndx_size); off += hdr.ndx_size; }
  if (hdr.inf_size) { std::memcpy(out.data() + off, b.inf.data(), hdr.inf_size); off += hdr.inf_size; }
  return out;
}

bool XBaseMutator::parse_dbf(std::span<const std::uint8_t> input, DbfFile &out) {
  out = {};
  if (input.size() < 32) return false;

  const std::uint8_t *p = input.data();
  out.version = p[0];
  std::memcpy(out.last_update, p + 1, 3);
  out.num_records = read_u32_le(p + 4);
  out.header_bytes = read_u16_le(p + 8);
  out.record_len = read_u16_le(p + 10);
  std::memcpy(out.reserved_0c, p + 12, 3);
  out.encryption_flag = p[15];
  std::memcpy(out.reserved_10, p + 16, 12);
  out.table_flags = p[28];
  out.code_page = p[29];
  std::memcpy(out.reserved_1e, p + 30, 2);

  // Parse 32-byte field descriptors until 0x0D or header_bytes
  std::size_t hdr_limit = std::min<std::size_t>(
      input.size(),
      out.header_bytes >= 32 ? static_cast<std::size_t>(out.header_bytes) : input.size());
  std::size_t off = 32;
  while (off < hdr_limit) {
    if (p[off] == 0x0Du) {
      ++off;
      break;
    }
    if (off + 32 > input.size()) break;
    FieldDesc f;
    std::memcpy(f.name, p + off, 11);
    f.type = p[off + 11];
    f.reserved_addr = read_u32_le(p + off + 12);
    f.length = p[off + 16];
    f.decimals = p[off + 17];
    std::memcpy(f.reserved_tail, p + off + 18, 14);
    out.fields.push_back(f);
    off += 32;
    if (out.fields.size() >= 128) break;
  }

  if (off < hdr_limit) {
    out.header_extra.assign(p + off, p + hdr_limit);
    off = hdr_limit;
  }

  std::size_t rlen = out.record_len;
  if (rlen == 0) rlen = sum_field_lengths(out);
  if (rlen > 0 && off < input.size()) {
    std::size_t max_recs = std::min<std::size_t>(out.num_records ? out.num_records : 64u, 64u);
    for (std::size_t i = 0; i < max_recs && off < input.size(); ++i) {
      if (p[off] == 0x1Au) {
        out.has_eof_marker = true;
        break;
      }
      std::size_t avail = std::min<std::size_t>(rlen, input.size() - off);
      std::vector<std::uint8_t> rec(rlen, ' ');
      std::memcpy(rec.data(), p + off, avail);
      out.records.push_back(std::move(rec));
      off += avail;
    }
    out.has_eof_marker = (off < input.size() && p[off] == 0x1Au);
  }

  return true;
}

std::vector<std::uint8_t> XBaseMutator::serialize_dbf(const DbfFile &dbf, std::size_t max_size) {
  std::vector<std::uint8_t> out;
  out.reserve(std::min<std::size_t>(max_size, 32 + dbf.fields.size() * 32 + 64 + dbf.records.size() * 64));

  // 32-byte header
  out.resize(32, 0);
  out[0] = dbf.version;
  std::memcpy(out.data() + 1, dbf.last_update, 3);
  write_u32_le(out.data() + 4, dbf.num_records);
  write_u16_le(out.data() + 8, dbf.header_bytes);
  write_u16_le(out.data() + 10, dbf.record_len);
  std::memcpy(out.data() + 12, dbf.reserved_0c, 3);
  out[15] = dbf.encryption_flag;
  std::memcpy(out.data() + 16, dbf.reserved_10, 12);
  out[28] = dbf.table_flags;
  out[29] = dbf.code_page;
  std::memcpy(out.data() + 30, dbf.reserved_1e, 2);

  // Field descriptors
  for (const auto &f : dbf.fields) {
    if (out.size() + 32 > max_size) break;
    std::size_t base = out.size();
    out.resize(base + 32, 0);
    std::memcpy(out.data() + base, f.name, 11);
    out[base + 11] = f.type;
    write_u32_le(out.data() + base + 12, f.reserved_addr);
    out[base + 16] = f.length;
    out[base + 17] = f.decimals;
    std::memcpy(out.data() + base + 18, f.reserved_tail, 14);
  }

  // Terminator 0x0D
  if (out.size() < max_size) out.push_back(0x0Du);

  // Optional header padding
  if (!dbf.header_extra.empty() && out.size() < max_size) {
    std::size_t n = std::min(dbf.header_extra.size(), max_size - out.size());
    out.insert(out.end(), dbf.header_extra.begin(), dbf.header_extra.begin() + static_cast<std::ptrdiff_t>(n));
  }

  // Record rows
  for (const auto &rec : dbf.records) {
    if (out.size() >= max_size) break;
    std::size_t n = std::min(rec.size(), max_size - out.size());
    out.insert(out.end(), rec.begin(), rec.begin() + static_cast<std::ptrdiff_t>(n));
  }

  if (dbf.has_eof_marker && out.size() < max_size) {
    out.push_back(0x1Au);
  }

  return out;
}

std::vector<std::uint8_t> XBaseMutator::mutate(
    std::span<const std::uint8_t> input,
    std::uint64_t seed,
    const MutateOptions &opts) {
  Rng rng(seed);

  Bundle b;
  if (!parse_bundle(input, b)) {
    return std::vector<std::uint8_t>(input.begin(), input.end());
  }

  DbfFile dbf;
  const bool dbf_ok = parse_dbf(b.dbf, dbf);

  std::uint32_t min_s = std::max<std::uint32_t>(1, opts.min_steps);
  std::uint32_t max_s = std::max<std::uint32_t>(min_s, opts.max_steps);
  std::uint32_t steps = min_s + rng.uniform(max_s - min_s + 1);

  for (std::uint32_t s = 0; s < steps; ++s) {
    std::uint32_t choice = rng.uniform(100);
    if (choice < 40 && dbf_ok) {
      mutate_dbf(dbf, !b.mdx.empty(), rng, opts);
    } else if (choice < 65 && !b.mdx.empty() && dbf_ok) {
      mutate_mdx(b.mdx, dbf, rng, opts);
    } else if (choice < 80 && !b.ndx.empty() && dbf_ok) {
      mutate_ndx(b.ndx, dbf, rng, opts);
    } else if (choice < 90 && (!b.dbt.empty() || b.is_bundle)) {
      mutate_dbt(b.dbt, rng, opts);
    } else if (choice < 96 && dbf_ok && (!b.dbt.empty() || b.is_bundle)) {
      sync_dbf_dbt_memo_link(dbf, b.dbt, rng, opts);
    } else if (dbf_ok) {
      mutate_dbf(dbf, !b.mdx.empty(), rng, opts);
    } else if (!b.dbf.empty()) {
      std::size_t pos = rng.uniform(static_cast<std::uint32_t>(b.dbf.size()));
      b.dbf[pos] ^= static_cast<std::uint8_t>(1u << rng.uniform(8));
    }
  }

  if (dbf_ok) {
    // Shield #170 & scan hangs: clamp any num_records > 256 (including >= 0x80000000)
    if (dbf.num_records > 256u) {
      dbf.num_records = static_cast<std::uint32_t>(dbf.records.size());
    }
    b.dbf = serialize_dbf(dbf, opts.max_size);
  }

  return serialize_bundle(b, opts.max_size);
}

std::vector<std::uint8_t> XBaseMutator::crossover(
    std::span<const std::uint8_t> a,
    std::span<const std::uint8_t> b,
    std::uint64_t seed,
    const MutateOptions &opts) {
  Rng rng(seed);
  Bundle ba, bb;
  if (!parse_bundle(a, ba) || !parse_bundle(b, bb)) {
    return mutate(a, seed, opts);
  }

  switch (rng.uniform(5)) {
    case 0: // Swap DBT
      if (!bb.dbt.empty()) {
        ba.dbt = bb.dbt;
        ba.is_bundle = true;
      }
      break;
    case 1: // Swap MDX
      if (!bb.mdx.empty()) {
        ba.mdx = bb.mdx;
        ba.is_bundle = true;
      }
      break;
    case 2: // Swap NDX + INF
      if (!bb.ndx.empty()) {
        ba.ndx = bb.ndx;
        ba.inf = bb.inf;
        ba.is_bundle = true;
      }
      break;
    case 3: // Splice DBF fields & records from B into A
    default: {
      DbfFile da, db;
      if (parse_dbf(ba.dbf, da) && parse_dbf(bb.dbf, db)) {
        if (!db.fields.empty() && da.fields.size() < 48) {
          const auto &f = db.fields[rng.uniform(static_cast<std::uint32_t>(db.fields.size()))];
          da.fields.push_back(f);
        }
        if (!db.records.empty() && da.records.size() < 32) {
          da.records.push_back(db.records[rng.uniform(static_cast<std::uint32_t>(db.records.size()))]);
        }
        sync_dbf_invariants(da, !ba.mdx.empty(), opts.fixup == FixupMode::Full || !opts.allow_invalid);
        ba.dbf = serialize_dbf(da, opts.max_size);
      }
      break;
    }
  }

  return serialize_bundle(ba, opts.max_size);
}

} // namespace xbase
