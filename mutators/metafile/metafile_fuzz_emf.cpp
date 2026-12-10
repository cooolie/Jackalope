#include "metafile_fuzz_detail.h"

namespace metafile::detail {

struct PlusObjectInfo {
    std::uint8_t id = 0;
    std::uint8_t type = 0;
};

std::vector<PlusObjectInfo> collect_plus_objects(const EmfDoc& doc) {
    std::vector<PlusObjectInfo> objects;
    for (const EmfRecord& rec : doc.records) {
        if (!rec.is_plus_comment) continue;
        for (const PlusRecord& plus : rec.plus_records) {
            if (plus.type == kPlusObject) {
                objects.push_back({
                    static_cast<std::uint8_t>(plus.flags & 0xFFu),
                    static_cast<std::uint8_t>((plus.flags >> 8) & 0x7Fu)
                });
            }
        }
    }
    return objects;
}

void mutate_plus_path_object(Bytes& payload, Rng& rng) {
    // EmfPlusPath: Version(4), PathPointCount(4), PathPointFlags(4), Points..., Types...
    if (payload.size() < 12) return;
    switch (rng.index(4)) {
    case 0: // Perturb PathPointCount
        write_le<std::uint32_t>(payload, 4, rng.pick(kInteresting32));
        break;
    case 1: { // Flip PathPointFlags (0x0800 relative, 0x4000 compressed, 0x1000 RLE)
        const std::uint32_t flags = read_le<std::uint32_t>(payload, 8);
        const std::uint32_t bit = rng.pick(std::array<std::uint32_t, 4>{0x0800u, 0x1000u, 0x4000u, 0x2000u});
        write_le<std::uint32_t>(payload, 8, flags ^ bit);
        break;
    }
    case 2: // Mutate RLE/type bytes near the end of the path object
        if (payload.size() > 12) {
            const std::size_t pos = rng.range(12, payload.size() - 1);
            payload[pos] = rng.pick(kInteresting8);
        }
        break;
    case 3:
        mutate_bytes_havoc(payload, rng, 65536);
        break;
    }
}

void mutate_plus_region_object(Bytes& payload, Rng& rng) {
    // EmfPlusRegion: Version(4), RegionNodeCount(4), RegionNode...
    if (payload.size() < 8) return;
    switch (rng.index(3)) {
    case 0: // Perturb RegionNodeCount
        write_le<std::uint32_t>(payload, 4, rng.pick(kInteresting32));
        break;
    case 1: { // Build a deep combine-node chain (tests recursion depth handling)
        const std::size_t depth = rng.range(4, 32);
        Bytes rebuilt;
        append_bytes(rebuilt, View(payload).first(4)); // Version
        push_le<std::uint32_t>(rebuilt, clamp_u32(depth * 2));
        for (std::size_t level = 0; level < depth; ++level) {
            push_le<std::uint32_t>(rebuilt, static_cast<std::uint32_t>(1 + rng.index(5))); // combine op 1..5
            push_le<std::uint32_t>(rebuilt, 0x10000002u); // RegionNodeDataTypeEmpty
        }
        push_le<std::uint32_t>(rebuilt, 0x10000003u); // RegionNodeDataTypeInfinite
        payload = std::move(rebuilt);
        break;
    }
    case 2: // Mutate node type tag
        if (payload.size() >= 12) {
            constexpr std::array<std::uint32_t, 10> kNodeTypes = {
                0u, 1u, 2u, 3u, 4u, 5u, 0x10000000u, 0x10000001u, 0x10000002u, 0x10000003u
            };
            write_le<std::uint32_t>(payload, 8, rng.pick(kNodeTypes));
        }
        break;
    }
}

bool toggle_plus_coordinates_exact(PlusRecord& rec, bool to_short) {
    struct Layout {
        std::uint16_t type;
        std::size_t start;
        std::size_t fields;
        bool is_array;
    };
    constexpr std::array<Layout, 11> kLayouts = {{
        {0x400Au, 8, 4, true},  {0x400Bu, 4, 4, true},  {0x400Cu, 8, 2, true},
        {0x400Du, 4, 2, true},  {0x400Eu, 4, 4, false}, {0x400Fu, 0, 4, false},
        {0x4010u, 12, 4, false},{0x4011u, 8, 4, false}, {0x4012u, 8, 4, false},
        {0x4019u, 4, 2, true},  {0x401Au, 24, 4, false},
    }};
    const bool is_short = (rec.flags & kPlusFlagCompressed) != 0;
    if (is_short == to_short) return false;
    const auto iter = std::ranges::find(kLayouts, rec.type, &Layout::type);
    if (iter == kLayouts.end() || rec.payload.size() < iter->start) return false;
    if (iter->fields == 2 && (rec.flags & kPlusFlagRelative)) return false;
    const std::size_t items = iter->is_array ? read_le<std::uint32_t>(rec.payload, iter->start - 4) : 1u;
    const std::size_t width = to_short ? 4u : 2u;
    const std::size_t trailing = rec.payload.size() - iter->start;
    const std::size_t item_bytes = width * iter->fields;
    if (item_bytes == 0 || trailing % item_bytes != 0 || trailing / item_bytes != items) return false;

    Bytes edited(rec.payload.begin(), rec.payload.begin() + static_cast<std::ptrdiff_t>(iter->start));
    for (std::size_t pos = iter->start; pos < rec.payload.size(); pos += width) {
        if (to_short) {
            const float val = std::bit_cast<float>(read_le<std::uint32_t>(rec.payload, pos));
            if (!(val >= -32768.0f && val <= 32767.0f && val == std::trunc(val))) return false;
            push_le<std::uint16_t>(edited, static_cast<std::uint16_t>(static_cast<std::int16_t>(val)));
        } else {
            const auto val = std::bit_cast<std::int16_t>(read_le<std::uint16_t>(rec.payload, pos));
            push_le<std::uint32_t>(edited, std::bit_cast<std::uint32_t>(static_cast<float>(val)));
        }
    }
    rec.flags ^= kPlusFlagCompressed;
    rec.payload = std::move(edited);
    return true;
}

void mutate_plus_record_semantic(PlusRecord& rec, const std::vector<PlusObjectInfo>& objects,
                                 const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    if (rec.type == kPlusHeader) {
        if (rng.chance(1, 2)) {
            rec.flags ^= 1u; // Toggle EmfPlusDual bit
        } else if (options.allow_invalid && rec.payload.size() >= 16) {
            write_le<std::uint32_t>(rec.payload, rng.index(4) * 4, rng.pick(kInteresting32));
        }
        return;
    }

    if (rec.type == kPlusObject) {
        const std::uint8_t obj_type = static_cast<std::uint8_t>((rec.flags >> 8) & 0x7Fu);
        const bool continued = (rec.flags & kPlusFlagContinued) != 0;
        // Check for nested metafile inside Image object (ObjectTypeImage = 5, ImageDataTypeMetafile = 2)
        if (!continued && obj_type == 5 && rec.payload.size() >= 16 &&
            read_le<std::uint32_t>(rec.payload, 4) == 2u && depth < options.max_recursion_depth &&
            rng.chance(1, 2)) {
            const std::uint32_t meta_size = read_le<std::uint32_t>(rec.payload, 12);
            const std::size_t avail = rec.payload.size() - 16;
            if (avail > 0) {
                const std::size_t take = std::min<std::size_t>(meta_size, avail);
                Bytes nested = mutate_internal(View(rec.payload).subspan(16, take), options, rng, depth + 1);
                Bytes rebuilt(rec.payload.begin(), rec.payload.begin() + 16);
                write_le<std::uint32_t>(rebuilt, 12, clamp_u32(nested.size()));
                append_bytes(rebuilt, nested);
                rec.payload = std::move(rebuilt);
                return;
            }
        }
        // Check for EMF+ Bitmap object (ObjectTypeImage = 5, ImageDataTypeBitmap = 1)
        if (!continued && obj_type == 5 && rec.payload.size() >= 28 &&
            read_le<std::uint32_t>(rec.payload, 4) == 1u && options.allow_invalid && rng.chance(1, 2)) {
            constexpr std::array<std::uint32_t, 8> kPixelFormats = {
                0x00030101u, 0x00030402u, 0x00030803u, 0x00021005u,
                0x00021808u, 0x000E200Bu, 0x0026200Au, 0x0034400Du
            };
            switch (rng.index(5)) {
            case 0: write_le<std::uint32_t>(rec.payload, 8, rng.pick(kInterestingDim32)); break;
            case 1: write_le<std::uint32_t>(rec.payload, 12, rng.pick(kInterestingDim32)); break;
            case 2: write_le<std::uint32_t>(rec.payload, 16, rng.pick(kInterestingDim32)); break;
            case 3: write_le<std::uint32_t>(rec.payload, 20, rng.pick(kPixelFormats)); break;
            case 4: write_le<std::uint32_t>(rec.payload, 24, rng.chance(1, 2) ? 0u : 1u); break;
            }
            return;
        }
        if (!options.allow_invalid) return;

        switch (rng.index(5)) {
        case 0: { // Mutate ObjectID (including out-of-range >=64)
            const std::uint8_t new_id = rng.chance(1, 2) ? static_cast<std::uint8_t>(rng.range(64, 255))
                                                         : static_cast<std::uint8_t>(rng.index(64));
            rec.flags = static_cast<std::uint16_t>((rec.flags & 0xFF00u) | new_id);
            break;
        }
        case 1: { // Mutate ObjectType (0..15)
            const std::uint16_t new_type = static_cast<std::uint16_t>(rng.index(16)) << 8;
            rec.flags = static_cast<std::uint16_t>((rec.flags & 0x80FFu) | new_type);
            break;
        }
        case 2: // Flip continuation bit or forge TotalObjectSize
            if (continued && rec.payload.size() >= 4 && rng.chance(2, 3)) {
                write_le<std::uint32_t>(rec.payload, 0, rng.pick(kInteresting32));
            } else {
                rec.flags ^= kPlusFlagContinued;
            }
            break;
        case 3:
            if (!continued && obj_type == 3) {
                mutate_plus_path_object(rec.payload, rng);
            } else if (!continued && obj_type == 4) {
                mutate_plus_region_object(rec.payload, rng);
            } else {
                mutate_bytes_havoc(rec.payload, rng, 65536);
            }
            break;
        case 4:
            mutate_bytes_havoc(rec.payload, rng, 65536);
            break;
        }
        return;
    }

    if (!options.allow_invalid) {
        toggle_plus_coordinates_exact(rec, rng.chance(1, 2));
        return;
    }

    switch (rng.index(5)) {
    case 0: { // Flip coordinate/brush/path flags independently of payload
        const std::uint16_t mask = rng.pick(std::array<std::uint16_t, 5>{0x8000u, 0x4000u, 0x2000u, 0x1000u, 0x0800u});
        rec.flags ^= mask;
        break;
    }
    case 1: { // Swap ObjectID to another defined object (type confusion) or out-of-range ID
        std::uint8_t new_id = static_cast<std::uint8_t>(rng.pick(kInteresting8));
        if (!objects.empty() && rng.chance(1, 2)) {
            new_id = rng.pick(objects).id;
        }
        rec.flags = static_cast<std::uint16_t>((rec.flags & 0xFF00u) | new_id);
        break;
    }
    case 2: { // Mutate count fields in array/string/clip records
        std::optional<std::size_t> count_offset;
        switch (rec.type) {
        case 0x400Au: // FillRects: BrushId(4), Count(4)
        case 0x400Cu: // FillPolygon: BrushId(4), Count(4)
        case 0x4016u: // FillClosedCurve: BrushId(4), Tension(4)? No, Count at 8
            count_offset = 4u;
            break;
        case 0x400Bu: // DrawRects: Count(4)
        case 0x400Du: // DrawLines: Count(4)
        case 0x4019u: // DrawBeziers: Count(4)
            count_offset = 0u;
            break;
        case 0x401Cu: // DrawString: BrushId(4), FormatId(4), Length(4)
            count_offset = 8u;
            break;
        case 0x4036u: // DrawDriverString: BrushId(4), DriverStringOptionsFlags(4), MatrixPresent(4), GlyphCount(4)
            count_offset = 12u;
            break;
        case 0x403Au: // SetTSClip: count in lower 15 bits of flags
            rec.flags = static_cast<std::uint16_t>((rec.flags & 0x8000u) | (rng.pick(kInteresting16) & 0x7FFFu));
            return;
        default:
            break;
        }
        if (count_offset && rec.payload.size() >= *count_offset + 4) {
            write_le<std::uint32_t>(rec.payload, *count_offset, rng.pick(kInteresting32));
        } else if (!rec.payload.empty()) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        break;
    }
    case 3:
        if (!toggle_plus_coordinates_exact(rec, rng.chance(1, 2)) && !rec.payload.empty()) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        break;
    case 4:
        if (!rec.payload.empty()) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        break;
    }
}

void mutate_emf_public_comment_nested(EmfRecord& rec, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    // rec.payload: DataSize(4), "GDIC"(4), PublicCommentIdentifier(4), ...
    if (rec.type != kEmrComment || rec.payload.size() < 12) return;
    if (read_le<std::uint32_t>(rec.payload, 4) != kGdicSignature) return;
    const std::uint32_t pub_id = read_le<std::uint32_t>(rec.payload, 8);

    if (pub_id == 0x80000001u && rec.payload.size() >= 28) {
        // EMR_COMMENT_WINDOWS_METAFILE: DataSize(4), GDIC(4), id(4), version(2), reserved(2), checksum(4), flags(4), winMetafileSize(4), data...
        const std::uint32_t wmf_size = read_le<std::uint32_t>(rec.payload, 24);
        const std::size_t avail = rec.payload.size() - 28;
        if (avail > 0 && depth < options.max_recursion_depth) {
            const std::size_t take = std::min<std::size_t>(wmf_size, avail);
            Bytes nested = mutate_internal(View(rec.payload).subspan(28, take), options, rng, depth + 1);
            Bytes rebuilt(rec.payload.begin(), rec.payload.begin() + 28);
            write_le<std::uint32_t>(rebuilt, 24, clamp_u32(nested.size()));
            append_bytes(rebuilt, nested);
            write_le<std::uint32_t>(rebuilt, 0, clamp_u32(rebuilt.size() - 4));
            rec.payload = std::move(rebuilt);
        } else if (options.allow_invalid) {
            write_le<std::uint32_t>(rec.payload, 24, rng.pick(kInteresting32));
        }
    } else if (pub_id == 0x40000004u && rec.payload.size() >= 32) {
        // EMR_COMMENT_MULTIFORMATS: DataSize(4), GDIC(4), id(4), OutputRect(16), CountFormats(4), aFormats[Count]...
        if (options.allow_invalid && rng.chance(1, 2)) {
            const std::size_t field = rng.chance(1, 2) ? 28u : (rec.payload.size() >= 48 ? 44u : 28u);
            write_le<std::uint32_t>(rec.payload, field, rng.pick(kInteresting32));
        } else if (depth < options.max_recursion_depth) {
            const std::uint32_t count = read_le<std::uint32_t>(rec.payload, 28);
            const std::size_t table_end = 32 + static_cast<std::size_t>(count) * 16;
            if (count > 0 && count <= 8 && table_end <= rec.payload.size()) {
                const std::size_t pick_idx = rng.index(count);
                const std::size_t entry = 32 + pick_idx * 16;
                const std::uint32_t sig = read_le<std::uint32_t>(rec.payload, entry);
                const std::uint32_t len = read_le<std::uint32_t>(rec.payload, entry + 8);
                const std::uint32_t off = read_le<std::uint32_t>(rec.payload, entry + 12);
                const std::size_t data_pos = 4u + off;
                if (sig == kEmfSignature && data_pos <= rec.payload.size() && len <= rec.payload.size() - data_pos) {
                    Bytes nested = mutate_internal(View(rec.payload).subspan(data_pos, len), options, rng, depth + 1);
                    pad_to(nested, 4);
                    const std::uint32_t new_off = clamp_u32(rec.payload.size() - 4);
                    write_le<std::uint32_t>(rec.payload, entry + 8, clamp_u32(nested.size()));
                    write_le<std::uint32_t>(rec.payload, entry + 12, new_off);
                    append_bytes(rec.payload, nested);
                    write_le<std::uint32_t>(rec.payload, 0, clamp_u32(rec.payload.size() - 4));
                }
            }
        }
    }
}

void mutate_emf_payload_semantic(EmfRecord& rec, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    if (rec.is_plus_comment) return;
    if (rec.type == kEmrComment && rec.payload.size() >= 12 &&
        read_le<std::uint32_t>(rec.payload, 4) == kGdicSignature) {
        mutate_emf_public_comment_nested(rec, options, rng, depth);
        return;
    }
    if (rec.type == kEmrHeader && rec.payload.size() >= 80) {
        if (!options.allow_invalid) return;
        // Offsets inside payload (file offset - 8):
        // 48: nHandles(2), 52: nDescription(4), 56: offDescription(4), 80: cbPixelFormat(4), 84: offPixelFormat(4)
        std::vector<std::size_t> fields = {52u, 56u};
        if (rec.payload.size() >= 88) {
            fields.push_back(80u);
            fields.push_back(84u);
        }
        if (rng.chance(1, 3)) {
            write_le<std::uint16_t>(rec.payload, 48, rng.pick(kInteresting16));
        } else {
            write_le<std::uint32_t>(rec.payload, rng.pick(fields), rng.pick(kInteresting32));
        }
        return;
    }

    if (!options.allow_invalid) {
        if ((rec.type == 42u || rec.type == 43u) && rec.payload.size() == 16) {
            rec.type = (rec.type == 42u) ? 43u : 42u;
        }
        return;
    }

    switch (rec.type) {
    case kEmrSelectObject:
    case kEmrDeleteObject:
        if (rec.payload.size() >= 4) {
            const std::uint32_t handle = rng.chance(1, 2)
                ? (0x80000000u | static_cast<std::uint32_t>(rng.index(32))) // stock object
                : rng.pick(kInteresting32);
            write_le<std::uint32_t>(rec.payload, 0, handle);
        }
        return;
    case kEmrRestoreDc:
        if (rec.payload.size() >= 4) {
            write_le<std::uint32_t>(rec.payload, 0, rng.pick(kInteresting32));
        }
        return;
    case 83u: // EMR_EXTTEXTOUTA
    case 84u: // EMR_EXTTEXTOUTW
        if (rec.payload.size() >= 68) {
            // EmrText starts at file offset 36 (payload offset 28):
            // +8: nChars(4), +12: offString(4), +16: fOptions(4), +36: offDx(4)
            const std::size_t field = rng.pick(std::array<std::size_t, 4>{36u, 40u, 44u, 64u});
            write_le<std::uint32_t>(rec.payload, field, rng.pick(kInteresting32));
        }
        return;
    case 2u: case 3u: case 4u: case 5u: case 6u:
    case 85u: case 86u: case 87u: case 88u: case 89u:
    case 56u: case 92u: // Poly / PolyDraw
        if (rec.payload.size() >= 20) {
            write_le<std::uint32_t>(rec.payload, 16, rng.pick(kInteresting32));
        }
        return;
    case 7u: case 8u: case 90u: case 91u: // PolyPoly
        if (rec.payload.size() >= 24) {
            const std::size_t field = rng.chance(1, 2) ? 16u : 20u;
            write_le<std::uint32_t>(rec.payload, field, rng.pick(kInteresting32));
        }
        return;
    case 76u: case 77u: case 78u: case 79u: case 80u: case 81u:
    case 93u: case 94u: case 95u: case 114u: case 116u: {
        // DIB offset/size pairs inside EMF DIB records (file offset - 8)
        std::size_t base = 0;
        if (rec.type == 93u || rec.type == 94u) base = 8u;
        else if (rec.type == 95u) base = 4u;
        else if (rec.type == 80u || rec.type == 81u) base = 40u;
        else if (rec.type == 79u) base = 88u;
        else base = 76u;
        if (rec.payload.size() >= base + 16) {
            if (rng.chance(1, 2)) {
                const std::uint32_t off_bmi = read_le<std::uint32_t>(rec.payload, base);
                if (off_bmi >= 8u && off_bmi - 8u + 12u <= rec.payload.size()) {
                    mutate_dib_header_semantic(rec.payload, off_bmi - 8u, rng, options.allow_invalid);
                    return;
                }
            }
            const std::size_t field = base + rng.index(4) * 4;
            write_le<std::uint32_t>(rec.payload, field, rng.pick(kInteresting32));
        }
        return;
    }
    default:
        if (is_emf_create_object(rec.type) && rec.payload.size() >= 4) {
            write_le<std::uint32_t>(rec.payload, 0, rng.pick(kInteresting32));
        } else if (!rec.payload.empty()) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        return;
    }
}

void mutate_emf_plus_layer(EmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    std::vector<std::size_t> plus_indices;
    for (std::size_t idx = 0; idx < doc.records.size(); ++idx) {
        if (doc.records[idx].is_plus_comment && !doc.records[idx].plus_records.empty()) {
            plus_indices.push_back(idx);
        }
    }
    if (plus_indices.empty()) return;

    const std::size_t target_outer = rng.pick(plus_indices);
    EmfRecord& comment = doc.records[target_outer];
    auto& inner = comment.plus_records;

    switch (rng.index(11)) {
    case 0: { // Split an EMF+ comment into two adjacent comments
        if (inner.size() >= 2 && doc.records.size() < 4096) {
            const std::size_t cut = rng.range(1, inner.size() - 1);
            EmfRecord second;
            second.type = kEmrComment;
            second.is_plus_comment = true;
            second.plus_records.assign(std::make_move_iterator(inner.begin() + static_cast<std::ptrdiff_t>(cut)),
                                       std::make_move_iterator(inner.end()));
            inner.erase(inner.begin() + static_cast<std::ptrdiff_t>(cut), inner.end());
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(target_outer + 1), std::move(second));
        }
        break;
    }
    case 1: { // Merge two adjacent EMF+ comments
        if (target_outer + 1 < doc.records.size() && doc.records[target_outer + 1].is_plus_comment) {
            auto& next_inner = doc.records[target_outer + 1].plus_records;
            inner.insert(inner.end(),
                         std::make_move_iterator(next_inner.begin()),
                         std::make_move_iterator(next_inner.end()));
            doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(target_outer + 1));
        }
        break;
    }
    case 2: { // Reorder two inner EMF+ records
        if (inner.size() >= 2) {
            const std::size_t first = rng.index(inner.size());
            const std::size_t second = rng.index(inner.size());
            if (!options.allow_invalid &&
                (inner[first].type == kPlusHeader || inner[second].type == kPlusHeader ||
                 inner[first].type == kPlusEof || inner[second].type == kPlusEof)) {
                break;
            }
            std::swap(inner[first], inner[second]);
        }
        break;
    }
    case 3: { // Delete or duplicate an inner EMF+ record (can break continuations/Save/Restore/EOF)
        if (inner.empty()) break;
        const std::size_t pos = rng.index(inner.size());
        if (rng.chance(1, 2)) {
            if (!options.allow_invalid &&
                (inner[pos].type == kPlusHeader || inner[pos].type == kPlusEof ||
                 (inner[pos].type == kPlusObject && (inner[pos].flags & kPlusFlagContinued)))) {
                break;
            }
            inner.erase(inner.begin() + static_cast<std::ptrdiff_t>(pos));
            if (inner.empty()) {
                doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(target_outer));
            }
        } else if (inner.size() < 2048) {
            PlusRecord copy = inner[pos];
            inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos + 1), std::move(copy));
        }
        break;
    }
    case 4: { // Insert EmfPlusComment / EmfPlusGetDC / orphan Save/Restore / early EOF
        if (inner.size() >= 2048) break;
        PlusRecord extra;
        if (!options.allow_invalid || rng.chance(1, 3)) {
            extra.type = kPlusComment;
            extra.payload = {'f', 'u', 'z', 'z', 0, 0, 0, 0};
        } else {
            switch (rng.index(4)) {
            case 0: extra.type = kPlusGetDc; break;
            case 1: extra.type = kPlusRestore; push_le<std::uint32_t>(extra.payload, rng.pick(kInteresting32)); break;
            case 2: extra.type = kPlusEndContainer; push_le<std::uint32_t>(extra.payload, rng.pick(kInteresting32)); break;
            case 3: extra.type = kPlusEof; break;
            }
        }
        const std::size_t pos = rng.index(inner.size() + 1);
        inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos), std::move(extra));
        break;
    }
    case 5: { // Semantic payload mutation on an inner EMF+ record
        const auto objects = collect_plus_objects(doc);
        mutate_plus_record_semantic(inner[rng.index(inner.size())], objects, options, rng, depth);
        break;
    }
    case 6: { // Single-record byte havoc on an inner EMF+ record
        if (options.allow_invalid) {
            mutate_bytes_havoc(inner[rng.index(inner.size())].payload, rng, 65536);
        }
        break;
    }
    case 7: { // Interrupt an EmfPlusObject continuation chain if present
        if (!options.allow_invalid) break;
        std::vector<std::size_t> continued_pos;
        for (std::size_t idx = 0; idx < inner.size(); ++idx) {
            if (inner[idx].type == kPlusObject && (inner[idx].flags & kPlusFlagContinued)) {
                continued_pos.push_back(idx);
            }
        }
        if (!continued_pos.empty()) {
            const std::size_t pos = rng.pick(continued_pos);
            switch (rng.index(4)) {
            case 0: {
                PlusRecord interrupt{kPlusComment, 0, 16, 4, {'x', 'y', 'z', 0}};
                inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos + 1), std::move(interrupt));
                break;
            }
            case 1:
                if (pos + 1 < inner.size()) {
                    inner.erase(inner.begin() + static_cast<std::ptrdiff_t>(pos + 1));
                }
                break;
            case 2:
                if (inner[pos].payload.size() >= 4) {
                    write_le<std::uint32_t>(inner[pos].payload, 0, rng.pick(kInteresting32));
                }
                break;
            case 3:
                if (rng.chance(1, 2) && inner.size() < 2048) {
                    PlusRecord dup = inner[pos];
                    inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos + 1), std::move(dup));
                } else if (inner[pos].payload.size() > 8) {
                    inner[pos].payload.resize(rng.range(4, inner[pos].payload.size() - 1));
                }
                break;
            }
        }
        break;
    }
    case 8: { // Inject or replace an inner EMF+ record from the global record pool
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->plus_records.empty() && inner.size() < 2048) {
            PlusRecord borrowed = rng.pick(options.record_pool->impl()->plus_records);
            if (!inner.empty() && rng.chance(1, 2)) {
                const std::size_t pos = rng.index(inner.size());
                if (options.allow_invalid || (inner[pos].type != kPlusHeader && inner[pos].type != kPlusEof)) {
                    inner[pos] = std::move(borrowed);
                }
            } else {
                const std::size_t pos = rng.index(inner.size() + 1);
                inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos), std::move(borrowed));
            }
        }
        break;
    }
    case 9: { // ObjectID type confusion: overwrite an existing ObjectID with another ObjectType
        if (!options.allow_invalid || inner.size() >= 2048) break;
        const auto objects = collect_plus_objects(doc);
        std::vector<PlusRecord> candidates;
        for (const auto& rec : inner) {
            if (rec.type == kPlusObject && (rec.flags & kPlusFlagContinued) == 0) {
                candidates.push_back(rec);
            }
        }
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->plus_objects.empty()) {
            candidates.push_back(rng.pick(options.record_pool->impl()->plus_objects));
        }
        if (!candidates.empty()) {
            PlusRecord confused = rng.pick(candidates);
            const std::uint8_t target_id = !objects.empty()
                ? rng.pick(objects).id
                : static_cast<std::uint8_t>(rng.index(64));
            confused.flags = static_cast<std::uint16_t>((confused.flags & 0xFF00u) | target_id);
            const std::size_t pos = rng.index(inner.size() + 1);
            inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos), std::move(confused));
        }
        break;
    }
    case 10: { // Deeply nested or mismatched Save/Restore and BeginContainer/EndContainer stack
        if (!options.allow_invalid || inner.size() >= 2040) break;
        const std::size_t pos = rng.index(inner.size() + 1);
        const std::size_t depth_n = rng.range(2, 6);
        std::vector<PlusRecord> seq;
        const bool use_container = rng.chance(1, 2);
        for (std::size_t i = 0; i < depth_n; ++i) {
            PlusRecord open;
            open.type = use_container ? kPlusBeginContainerNoParams : kPlusSave;
            push_le<std::uint32_t>(open.payload, static_cast<std::uint32_t>(i + 1));
            seq.push_back(std::move(open));
        }
        PlusRecord close;
        close.type = use_container ? kPlusEndContainer : kPlusRestore;
        push_le<std::uint32_t>(close.payload, rng.chance(1, 2) ? 1u : rng.pick(kInteresting32));
        seq.push_back(std::move(close));
        inner.insert(inner.begin() + static_cast<std::ptrdiff_t>(pos),
                     std::make_move_iterator(seq.begin()),
                     std::make_move_iterator(seq.end()));
        break;
    }
    }
}

void mutate_emf_step(EmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    const bool has_plus = std::ranges::any_of(doc.records, [](const EmfRecord& r) { return r.is_plus_comment; });
    if (has_plus && rng.chance(1, 2)) {
        mutate_emf_plus_layer(doc, options, rng, depth);
        return;
    }

    const std::size_t first_editable = (!doc.records.empty() && doc.records.front().type == kEmrHeader) ? 1u : 0u;
    const std::size_t end_editable = (!doc.records.empty() && doc.records.back().type == kEmrEof)
        ? doc.records.size() - 1
        : doc.records.size();
    const std::size_t editable_count = end_editable > first_editable ? (end_editable - first_editable) : 0u;

    switch (rng.index(11)) {
    case 0: { // Reorder arbitrary outer records
        if (editable_count >= 2) {
            const std::size_t first = first_editable + rng.index(editable_count);
            const std::size_t second = first_editable + rng.index(editable_count);
            std::swap(doc.records[first], doc.records[second]);
        }
        break;
    }
    case 1: { // Delete outer record or range
        if (editable_count >= 1) {
            const std::size_t pos = first_editable + rng.index(editable_count);
            const std::size_t len = rng.range(1, std::min<std::size_t>(4, end_editable - pos));
            doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                              doc.records.begin() + static_cast<std::ptrdiff_t>(pos + len));
        }
        break;
    }
    case 2: { // Duplicate outer record or slice
        if (editable_count >= 1 && doc.records.size() < 4096) {
            const std::size_t src = first_editable + rng.index(editable_count);
            const std::size_t len = rng.range(1, std::min<std::size_t>(4, end_editable - src));
            const std::size_t dst = first_editable + rng.index(editable_count + 1);
            std::vector<EmfRecord> slice(doc.records.begin() + static_cast<std::ptrdiff_t>(src),
                                         doc.records.begin() + static_cast<std::ptrdiff_t>(src + len));
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(dst),
                               std::make_move_iterator(slice.begin()),
                               std::make_move_iterator(slice.end()));
        }
        break;
    }
    case 3: { // Break object/DC/path pairing or insert SaveDC/RestoreDC
        if (!options.allow_invalid) {
            EmfRecord save_rec{kEmrSaveDc, 8, {}};
            EmfRecord restore_rec{kEmrRestoreDc, 12, {0xFFu, 0xFFu, 0xFFu, 0xFFu}};
            const std::size_t pos = first_editable + rng.index(editable_count + 1);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), restore_rec);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), save_rec);
        } else {
            std::vector<std::size_t> anchors;
            for (std::size_t idx = first_editable; idx < end_editable; ++idx) {
                const std::uint32_t rec_type = doc.records[idx].type;
                if (is_emf_create_object(rec_type) || rec_type == kEmrSaveDc || rec_type == kEmrBeginPath) {
                    anchors.push_back(idx);
                }
            }
            if (!anchors.empty() && rng.chance(2, 3)) {
                const std::size_t victim = rng.pick(anchors);
                doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(victim));
            } else {
                EmfRecord orphan{kEmrRestoreDc, 12, {}};
                push_le<std::uint32_t>(orphan.payload, rng.pick(kInteresting32));
                const std::size_t pos = first_editable + rng.index(editable_count + 1);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(orphan));
            }
        }
        break;
    }
    case 4: { // Semantic payload mutation (including header, text, DIB offsets, nested comments)
        if (!doc.records.empty()) {
            const std::size_t target = rng.index(doc.records.size());
            mutate_emf_payload_semantic(doc.records[target], options, rng, depth);
        }
        break;
    }
    case 5: { // Single-record byte havoc (outer lengths fixed by serializer)
        if (options.allow_invalid && editable_count >= 1) {
            EmfRecord& target = doc.records[first_editable + rng.index(editable_count)];
            if (target.is_plus_comment && !target.plus_records.empty()) {
                mutate_bytes_havoc(target.plus_records[rng.index(target.plus_records.size())].payload, rng, 65536);
            } else {
                mutate_bytes_havoc(target.payload, rng, 65536);
            }
        }
        break;
    }
    case 6: { // EOF / framing mutation
        if (!options.allow_invalid) break;
        switch (rng.index(3)) {
        case 0: // Early EOF
            if (editable_count >= 1) {
                EmfRecord eof{kEmrEof, 20, {}};
                push_le<std::uint32_t>(eof.payload, 0u);  // nPalEntries
                push_le<std::uint32_t>(eof.payload, 16u); // offPalEntries
                push_le<std::uint32_t>(eof.payload, 20u); // nSizeLast
                const std::size_t pos = first_editable + rng.index(editable_count);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(eof));
            }
            break;
        case 1: // Strip EOF
            if (!doc.records.empty() && doc.records.back().type == kEmrEof) {
                doc.records.pop_back();
            }
            break;
        case 2: // Trailing junk
            mutate_bytes_havoc(doc.raw_tail, rng, 64);
            break;
        }
        break;
    }
    case 7: { // Mutate outer record type
        if (options.allow_invalid && editable_count >= 1) {
            EmfRecord& target = doc.records[first_editable + rng.index(editable_count)];
            if (!target.is_plus_comment) {
                target.type = rng.chance(1, 2) ? static_cast<std::uint32_t>(rng.range(1, 122))
                                               : rng.pick(kInteresting32);
            }
        }
        break;
    }
    case 8: { // Insert private comment
        if (doc.records.size() < 4096) {
            EmfRecord note{kEmrComment, 20, {}};
            push_le<std::uint32_t>(note.payload, 8u);
            append_bytes(note.payload, View(reinterpret_cast<const Byte*>("fuzztest"), 8));
            const std::size_t pos = first_editable + rng.index(editable_count + 1);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(note));
        }
        break;
    }
    case 9: { // Inject or replace an outer EMF record from the global record pool
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->emf_records.empty() && doc.records.size() < 4096) {
            EmfRecord borrowed = rng.pick(options.record_pool->impl()->emf_records);
            if (editable_count >= 1 && rng.chance(1, 2)) {
                doc.records[first_editable + rng.index(editable_count)] = std::move(borrowed);
            } else {
                const std::size_t pos = first_editable + rng.index(editable_count + 1);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(borrowed));
            }
        }
        break;
    }
    case 10: { // EMF ihObject slot reuse / type confusion
        if (!options.allow_invalid || doc.records.size() >= 4090) break;
        std::vector<EmfRecord> creators;
        for (std::size_t idx = first_editable; idx < end_editable; ++idx) {
            if (is_emf_create_object(doc.records[idx].type) && doc.records[idx].payload.size() >= 4) {
                creators.push_back(doc.records[idx]);
            }
        }
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->emf_creators.empty()) {
            creators.push_back(rng.pick(options.record_pool->impl()->emf_creators));
        }
        if (creators.size() >= 2) {
            EmfRecord first = rng.pick(creators);
            EmfRecord second = rng.pick(creators);
            const std::uint32_t handle = read_le<std::uint32_t>(first.payload, 0);
            const std::uint32_t shared_ih = (handle > 0 && handle < 1024) ? handle : static_cast<std::uint32_t>(rng.range(1, 16));
            write_le<std::uint32_t>(first.payload, 0, shared_ih);
            write_le<std::uint32_t>(second.payload, 0, shared_ih);
            EmfRecord sel{kEmrSelectObject, 12, {}};
            push_le<std::uint32_t>(sel.payload, shared_ih);
            EmfRecord del{kEmrDeleteObject, 12, {}};
            push_le<std::uint32_t>(del.payload, shared_ih);
            const std::size_t pos = first_editable + rng.index(editable_count + 1);
            std::vector<EmfRecord> seq;
            seq.push_back(std::move(first));
            seq.push_back(sel);
            if (rng.chance(1, 2)) seq.push_back(std::move(del));
            seq.push_back(std::move(second));
            seq.push_back(std::move(sel));
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                               std::make_move_iterator(seq.begin()),
                               std::make_move_iterator(seq.end()));
        }
        break;
    }
    }
}


} // namespace metafile::detail
