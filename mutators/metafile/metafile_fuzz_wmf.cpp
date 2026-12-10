#include "metafile_fuzz_detail.h"

namespace metafile::detail {

std::optional<std::size_t> find_wmf_dib_offset(const WmfRecord& rec) noexcept {
    std::array<std::size_t, 5> candidates{};
    std::size_t count = 0;
    switch (rec.type) {
    case 0x0142u: // META_DIBCREATEPATTERNBRUSH
        candidates[count++] = 4u;
        break;
    case 0x0940u: // META_DIBBITBLT
        candidates[count++] = 16u;
        candidates[count++] = 18u;
        break;
    case 0x0B41u: // META_DIBSTRETCHBLT
        candidates[count++] = 20u;
        candidates[count++] = 22u;
        break;
    case 0x0D33u: // META_SETDIBTODEV
        candidates[count++] = 18u;
        break;
    case 0x0F43u: // META_STRETCHDIB
        candidates[count++] = 22u;
        break;
    default:
        return std::nullopt;
    }
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t off = candidates[i];
        if (off + 12 <= rec.payload.size()) {
            const std::uint32_t sz = read_le<std::uint32_t>(rec.payload, off);
            if (sz == 12u || sz == 40u || sz == 52u || sz == 56u || sz == 108u || sz == 124u) {
                return off;
            }
        }
    }
    return std::nullopt;
}

void mutate_wmf_embedded_emf(WmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    std::vector<std::pair<std::size_t, std::size_t>> groups;
    for (std::size_t idx = 0; idx < doc.records.size();) {
        if (!is_wmf_embedded_emf_escape(doc.records[idx])) {
            ++idx;
            continue;
        }
        std::size_t end = idx + 1;
        while (end < doc.records.size() && is_wmf_embedded_emf_escape(doc.records[end])) {
            ++end;
        }
        groups.emplace_back(idx, end);
        idx = end;
    }
    if (groups.empty()) return;

    const auto [start, end] = rng.pick(groups);
    Bytes embedded;
    for (std::size_t idx = start; idx < end; ++idx) {
        const Bytes& payload = doc.records[idx].payload;
        if (payload.size() < 38) continue;
        const std::uint32_t chunk_len = read_le<std::uint32_t>(payload, 26);
        const std::size_t take = std::min<std::size_t>(chunk_len, payload.size() - 38);
        append_bytes(embedded, View(payload).subspan(38, take));
    }
    if (embedded.empty()) return;

    if (depth < options.max_recursion_depth && rng.chance(2, 3)) {
        embedded = mutate_internal(embedded, options, rng, depth + 1);
        if (embedded.empty()) return;
    }

    const std::size_t max_chunk = std::min<std::size_t>(8192, std::max<std::size_t>(16, embedded.size()));
    std::size_t chunk_size = rng.range(16, max_chunk);
    chunk_size = std::max<std::size_t>(4, chunk_size & ~std::size_t{3});
    const std::size_t total_segments = (embedded.size() + chunk_size - 1) / chunk_size;
    const std::uint16_t spec_xor = static_cast<std::uint16_t>(wmf_xor_words(embedded, 0xFFFFu));

    std::vector<WmfRecord> rebuilt;
    rebuilt.reserve(total_segments);
    std::size_t offset = 0;
    for (std::size_t seg = 0; seg < total_segments; ++seg) {
        const std::size_t take = std::min(chunk_size, embedded.size() - offset);
        const std::size_t remaining = embedded.size() - offset - take;
        WmfRecord rec;
        rec.type = kWmfEscape;
        push_le<std::uint16_t>(rec.payload, kWmfEscapeEnhancedMetafile);
        push_le<std::uint16_t>(rec.payload, static_cast<std::uint16_t>(34 + take));
        push_le<std::uint32_t>(rec.payload, kWmfCommentSignature);
        push_le<std::uint32_t>(rec.payload, 1u);       // CommentType
        push_le<std::uint32_t>(rec.payload, 0x00010000u); // Version
        push_le<std::uint16_t>(rec.payload, seg == 0 ? spec_xor : std::uint16_t{0});
        push_le<std::uint32_t>(rec.payload, 0u);       // Flags
        push_le<std::uint32_t>(rec.payload, clamp_u32(total_segments));
        push_le<std::uint32_t>(rec.payload, clamp_u32(take));
        push_le<std::uint32_t>(rec.payload, clamp_u32(remaining));
        push_le<std::uint32_t>(rec.payload, clamp_u32(embedded.size()));
        append_bytes(rec.payload, View(embedded).subspan(offset, take));
        pad_to(rec.payload, 2);
        rec.declared_words = clamp_u32((6 + rec.payload.size()) / 2);
        rebuilt.push_back(std::move(rec));
        offset += take;
    }

    if (options.allow_invalid && rng.chance(1, 5) && !rebuilt.empty()) {
        const std::size_t victim = rng.index(rebuilt.size());
        write_le<std::uint32_t>(rebuilt[victim].payload, 22 + rng.index(4) * 4, rng.pick(kInteresting32));
    }

    doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(start),
                      doc.records.begin() + static_cast<std::ptrdiff_t>(end));
    doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(start),
                       std::make_move_iterator(rebuilt.begin()),
                       std::make_move_iterator(rebuilt.end()));
}

void mutate_wmf_payload_semantic(WmfRecord& rec, Rng& rng, bool allow_invalid) {
    if (rec.payload.empty()) return;
    switch (rec.type) {
    case 0x0324u: // META_POLYGON
    case 0x0325u: // META_POLYLINE
        if (rec.payload.size() >= 2 && allow_invalid) {
            write_le<std::uint16_t>(rec.payload, 0, rng.pick(kInteresting16));
        }
        return;
    case 0x0538u: // META_POLYPOLYGON
        if (rec.payload.size() >= 2 && allow_invalid) {
            const std::size_t max_words = std::min<std::size_t>(rec.payload.size() / 2, 8);
            const std::size_t word_idx = rng.index(max_words);
            write_le<std::uint16_t>(rec.payload, word_idx * 2, rng.pick(kInteresting16));
        }
        return;
    case 0x0A32u: // META_EXTTEXTOUT
        if (rec.payload.size() >= 8 && allow_invalid) {
            // y(2), x(2), count(2), fwOpts(2)
            const std::size_t field = rng.chance(1, 2) ? 4u : 6u;
            write_le<std::uint16_t>(rec.payload, field, rng.pick(kInteresting16));
        }
        return;
    case kWmfSelectObject:
    case kWmfDeleteObject:
        if (rec.payload.size() >= 2) {
            write_le<std::uint16_t>(rec.payload, 0, allow_invalid ? rng.pick(kInteresting16) : static_cast<std::uint16_t>(rng.index(16)));
        }
        return;
    case kWmfRestoreDc:
        if (rec.payload.size() >= 2) {
            write_le<std::uint16_t>(rec.payload, 0, rng.pick(kInteresting16));
        }
        return;
    case kWmfEscape:
        if (rec.payload.size() >= 4 && allow_invalid) {
            const std::size_t field = rng.chance(1, 2) ? 0u : 2u;
            write_le<std::uint16_t>(rec.payload, field, rng.pick(kInteresting16));
        }
        return;
    case 0x0418u: // META_ELLIPSE
    case 0x041Bu: // META_RECTANGLE
        rec.type = (rec.type == 0x0418u) ? 0x041Bu : 0x0418u;
        return;
    case 0x0142u: // META_DIBCREATEPATTERNBRUSH
    case 0x0940u: // META_DIBBITBLT
    case 0x0B41u: // META_DIBSTRETCHBLT
    case 0x0D33u: // META_SETDIBTODEV
    case 0x0F43u: // META_STRETCHDIB
        if (const auto dib_off = find_wmf_dib_offset(rec)) {
            mutate_dib_header_semantic(rec.payload, *dib_off, rng, allow_invalid);
            return;
        }
        if (allow_invalid) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        return;
    default:
        if (allow_invalid) {
            mutate_bytes_havoc(rec.payload, rng, 65536);
        }
        return;
    }
}

void mutate_wmf_step(WmfDoc& doc, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    const std::size_t editable_count = (!doc.records.empty() && doc.records.back().type == kWmfEof)
        ? doc.records.size() - 1
        : doc.records.size();

    switch (rng.index(12)) {
    case 0: { // Reorder / swap arbitrary records
        if (editable_count >= 2) {
            const std::size_t first = rng.index(editable_count);
            const std::size_t second = rng.index(editable_count);
            std::swap(doc.records[first], doc.records[second]);
        }
        break;
    }
    case 1: { // Delete record or range
        if (editable_count >= 1) {
            const std::size_t pos = rng.index(editable_count);
            const std::size_t len = rng.range(1, std::min<std::size_t>(4, editable_count - pos));
            doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                              doc.records.begin() + static_cast<std::ptrdiff_t>(pos + len));
        }
        break;
    }
    case 2: { // Duplicate record or slice
        if (editable_count >= 1 && doc.records.size() < 4096) {
            const std::size_t src = rng.index(editable_count);
            const std::size_t len = rng.range(1, std::min<std::size_t>(4, editable_count - src));
            const std::size_t dst = rng.index(editable_count + 1);
            std::vector<WmfRecord> slice(doc.records.begin() + static_cast<std::ptrdiff_t>(src),
                                         doc.records.begin() + static_cast<std::ptrdiff_t>(src + len));
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(dst),
                               std::make_move_iterator(slice.begin()),
                               std::make_move_iterator(slice.end()));
        }
        break;
    }
    case 3: { // Insert SaveDC/RestoreDC or break object/state pairing
        if (!options.allow_invalid) {
            WmfRecord save_rec{kWmfSaveDc, 3, {}};
            WmfRecord restore_rec{kWmfRestoreDc, 4, {0xFFu, 0xFFu}};
            const std::size_t pos = rng.index(editable_count + 1);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), restore_rec);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), save_rec);
        } else {
            std::vector<std::size_t> creators;
            for (std::size_t idx = 0; idx < editable_count; ++idx) {
                if (is_wmf_create_object(doc.records[idx].type) || doc.records[idx].type == kWmfSaveDc) {
                    creators.push_back(idx);
                }
            }
            if (!creators.empty() && rng.chance(2, 3)) {
                const std::size_t victim = rng.pick(creators);
                doc.records.erase(doc.records.begin() + static_cast<std::ptrdiff_t>(victim));
            } else {
                WmfRecord orphan{kWmfRestoreDc, 4, {}};
                push_le<std::uint16_t>(orphan.payload, rng.pick(kInteresting16));
                const std::size_t pos = rng.index(editable_count + 1);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(orphan));
            }
        }
        break;
    }
    case 4: { // Semantic payload mutation
        if (editable_count >= 1) {
            mutate_wmf_payload_semantic(doc.records[rng.index(editable_count)], rng, options.allow_invalid);
        }
        break;
    }
    case 5: { // Single-record byte havoc (outer lengths fixed by serializer)
        if (options.allow_invalid && editable_count >= 1) {
            mutate_bytes_havoc(doc.records[rng.index(editable_count)].payload, rng, 65536);
        }
        break;
    }
    case 6: { // Recursive nested EMF mutation
        mutate_wmf_embedded_emf(doc, options, rng, depth);
        break;
    }
    case 7: { // Header / Placeable wrapper mutation
        if (doc.header.size() == 18) {
            if (rng.chance(1, 2)) {
                const std::uint16_t cur = read_le<std::uint16_t>(doc.header, 0);
                write_le<std::uint16_t>(doc.header, 0, cur == 1 ? std::uint16_t{2} : std::uint16_t{1});
            } else if (options.allow_invalid) {
                const std::size_t field = rng.pick(std::array<std::size_t, 3>{4u, 10u, 16u});
                write_le<std::uint16_t>(doc.header, field, rng.pick(kInteresting16));
            }
        }
        if (doc.has_placeable && doc.placeable_header.size() == 22 && options.allow_invalid && rng.chance(1, 2)) {
            const std::size_t field = rng.pick(std::array<std::size_t, 5>{6u, 8u, 10u, 12u, 14u});
            write_le<std::uint16_t>(doc.placeable_header, field, rng.pick(kInteresting16));
        }
        break;
    }
    case 8: { // EOF / framing mutation
        if (!options.allow_invalid) break;
        switch (rng.index(3)) {
        case 0: // Early EOF
            if (editable_count >= 1) {
                const std::size_t pos = rng.index(editable_count);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), WmfRecord{kWmfEof, 3, {}});
            }
            break;
        case 1: // Strip EOF
            if (!doc.records.empty() && doc.records.back().type == kWmfEof) {
                doc.records.pop_back();
            }
            break;
        case 2: // Append or truncate raw tail
            mutate_bytes_havoc(doc.raw_tail, rng, 64);
            break;
        }
        break;
    }
    case 9: { // Mutate record opcode
        if (options.allow_invalid && editable_count >= 1) {
            constexpr std::array<std::uint16_t, 12> kOps = {
                0x001Eu, 0x0127u, 0x012Du, 0x01F0u, 0x0324u, 0x0325u,
                0x0418u, 0x041Bu, 0x0538u, 0x0626u, 0x0A32u, 0x0F43u
            };
            doc.records[rng.index(editable_count)].type = rng.pick(kOps);
        }
        break;
    }
    case 10: { // Inject or replace a record from the global record pool
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->wmf_records.empty() && doc.records.size() < 4096) {
            const auto& pool = options.record_pool->impl()->wmf_records;
            WmfRecord borrowed = rng.pick(pool);
            if (editable_count >= 1 && rng.chance(1, 2)) {
                doc.records[rng.index(editable_count)] = std::move(borrowed);
            } else {
                const std::size_t pos = rng.index(editable_count + 1);
                doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos), std::move(borrowed));
            }
        }
        break;
    }
    case 11: { // Object handle slot reuse / type confusion sequence
        if (!options.allow_invalid || doc.records.size() >= 4090) break;
        std::vector<WmfRecord> creators;
        for (std::size_t idx = 0; idx < editable_count; ++idx) {
            if (is_wmf_create_object(doc.records[idx].type)) {
                creators.push_back(doc.records[idx]);
            }
        }
        if (options.record_pool && options.record_pool->impl() &&
            !options.record_pool->impl()->wmf_creators.empty()) {
            creators.push_back(rng.pick(options.record_pool->impl()->wmf_creators));
        }
        if (creators.size() >= 2) {
            const WmfRecord& first = rng.pick(creators);
            const WmfRecord& second = rng.pick(creators);
            const std::uint16_t slot = static_cast<std::uint16_t>(rng.index(4));
            WmfRecord sel{kWmfSelectObject, 4, {}};
            push_le<std::uint16_t>(sel.payload, slot);
            WmfRecord del{kWmfDeleteObject, 4, {}};
            push_le<std::uint16_t>(del.payload, slot);
            const std::size_t pos = rng.index(editable_count + 1);
            std::vector<WmfRecord> seq;
            seq.push_back(first);
            seq.push_back(sel);
            seq.push_back(del);
            seq.push_back(second);
            seq.push_back(sel);
            doc.records.insert(doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                               std::make_move_iterator(seq.begin()),
                               std::make_move_iterator(seq.end()));
        }
        break;
    }
    }
}


} // namespace metafile::detail
