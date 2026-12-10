#include "metafile_fuzz_detail.h"

namespace metafile::detail {

ContainerKind detect_container(View data) noexcept {
    if (data.size() >= 4 && read_le<std::uint32_t>(data, 0) == kPlaceableKey) {
        return ContainerKind::PlaceableWmf;
    }
    if (data.size() >= 44 &&
        read_le<std::uint32_t>(data, 0) == kEmrHeader &&
        read_le<std::uint32_t>(data, 40) == kEmfSignature) {
        return ContainerKind::Emf;
    }
    if (data.size() >= 18) {
        const std::uint16_t storage = read_le<std::uint16_t>(data, 0);
        const std::uint16_t header_words = read_le<std::uint16_t>(data, 2);
        const std::uint16_t version = read_le<std::uint16_t>(data, 4);
        if ((storage == 1 || storage == 2) && header_words == 9 &&
            (version == 0x0100u || version == 0x0300u)) {
            return ContainerKind::Wmf;
        }
    }
    return ContainerKind::Unknown;
}

void mutate_bytes_havoc(Bytes& buffer, Rng& rng, std::size_t max_len) {
    if (buffer.empty()) {
        const std::size_t count = rng.range(1, std::min<std::size_t>(16, std::max<std::size_t>(1, max_len)));
        buffer.resize(count);
        for (Byte& elem : buffer) elem = static_cast<Byte>(rng.next_u32());
        return;
    }
    const std::uint32_t ops = static_cast<std::uint32_t>(rng.range(1, 3));
    for (std::uint32_t step = 0; step < ops && !buffer.empty(); ++step) {
        switch (rng.index(7)) {
        case 0: {
            const std::size_t pos = rng.index(buffer.size());
            buffer[pos] ^= static_cast<Byte>(1u << rng.index(8));
            break;
        }
        case 1: {
            const std::size_t pos = rng.index(buffer.size());
            buffer[pos] = rng.pick(kInteresting8);
            break;
        }
        case 2: {
            if (buffer.size() >= 2) {
                const std::size_t pos = rng.index(buffer.size() - 1);
                write_le<std::uint16_t>(buffer, pos, rng.pick(kInteresting16));
            } else {
                buffer[0] ^= 0xFFu;
            }
            break;
        }
        case 3: {
            if (buffer.size() >= 4) {
                const std::size_t pos = rng.index(buffer.size() - 3);
                write_le<std::uint32_t>(buffer, pos, rng.pick(kInteresting32));
            } else {
                buffer[rng.index(buffer.size())] = static_cast<Byte>(rng.next_u32());
            }
            break;
        }
        case 4: {
            const std::size_t pos = rng.index(buffer.size());
            const int delta = static_cast<int>(rng.range(1, 35)) * (rng.chance(1, 2) ? 1 : -1);
            buffer[pos] = static_cast<Byte>(static_cast<int>(buffer[pos]) + delta);
            break;
        }
        case 5: {
            if (buffer.size() > 1) {
                const std::size_t pos = rng.index(buffer.size());
                const std::size_t len = rng.range(1, std::min<std::size_t>(16, buffer.size() - pos));
                buffer.erase(buffer.begin() + static_cast<std::ptrdiff_t>(pos),
                             buffer.begin() + static_cast<std::ptrdiff_t>(pos + len));
            }
            break;
        }
        case 6: {
            if (buffer.size() < max_len) {
                const std::size_t avail = max_len - buffer.size();
                const std::size_t len = rng.range(1, std::min<std::size_t>(16, avail));
                const std::size_t pos = rng.index(buffer.size() + 1);
                Bytes chunk(len);
                if (rng.chance(1, 2) && buffer.size() >= len) {
                    const std::size_t src = rng.index(buffer.size() - len + 1);
                    std::copy_n(buffer.begin() + static_cast<std::ptrdiff_t>(src), len, chunk.begin());
                } else {
                    const Byte fill = rng.chance(1, 2) ? rng.pick(kInteresting8) : static_cast<Byte>(rng.next_u32());
                    std::fill(chunk.begin(), chunk.end(), fill);
                }
                buffer.insert(buffer.begin() + static_cast<std::ptrdiff_t>(pos), chunk.begin(), chunk.end());
            }
            break;
        }
        }
    }
}


bool is_wmf_create_object(std::uint16_t type) noexcept {
    switch (type) {
    case 0x00F7u: // META_CREATEPALETTE
    case 0x01F9u: // META_CREATEPATTERNBRUSH
    case 0x02FAu: // META_CREATEPENINDIRECT
    case 0x02FBu: // META_CREATEFONTINDIRECT
    case 0x02FCu: // META_CREATEBRUSHINDIRECT
    case 0x06FFu: // META_CREATEREGION
    case 0x0142u: // META_DIBCREATEPATTERNBRUSH
        return true;
    default:
        return false;
    }
}

bool is_emf_create_object(std::uint32_t type) noexcept {
    switch (type) {
    case 38u:  // EMR_CREATEPEN
    case 39u:  // EMR_CREATEBRUSHINDIRECT
    case 49u:  // EMR_CREATEPALETTE
    case 82u:  // EMR_EXTCREATEFONTINDIRECTW
    case 93u:  // EMR_CREATEMONOBRUSH
    case 94u:  // EMR_CREATEDIBPATTERNBRUSHPT
    case 95u:  // EMR_EXTCREATEPEN
    case 104u: // EMR_CREATECOLORSPACE
    case 122u: // EMR_CREATECOLORSPACEW
        return true;
    default:
        return false;
    }
}

bool is_wmf_embedded_emf_escape(const WmfRecord& record) noexcept {
    return record.type == kWmfEscape &&
           record.payload.size() >= 38 &&
           read_le<std::uint16_t>(record.payload, 0) == kWmfEscapeEnhancedMetafile &&
           read_le<std::uint32_t>(record.payload, 4) == kWmfCommentSignature;
}

WmfDoc parse_wmf_tolerant(View data, bool placeable) {
    WmfDoc doc;
    std::size_t pos = 0;
    if (placeable && data.size() >= 22) {
        doc.has_placeable = true;
        doc.placeable_header.assign(data.begin(), data.begin() + 22);
        pos = 22;
    }
    if (data.size() - pos < 18) {
        doc.raw_tail.assign(data.begin() + static_cast<std::ptrdiff_t>(pos), data.end());
        return doc;
    }
    doc.header.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                      data.begin() + static_cast<std::ptrdiff_t>(pos + 18));
    pos += 18;

    while (pos + 6 <= data.size()) {
        const std::uint32_t words = read_le<std::uint32_t>(data, pos);
        const std::uint16_t type = read_le<std::uint16_t>(data, pos + 4);
        if (words < 3 || words > (data.size() - pos) / 2) {
            break;
        }
        const std::size_t byte_len = static_cast<std::size_t>(words) * 2;
        WmfRecord rec;
        rec.type = type;
        rec.declared_words = words;
        rec.payload.assign(data.begin() + static_cast<std::ptrdiff_t>(pos + 6),
                           data.begin() + static_cast<std::ptrdiff_t>(pos + byte_len));
        doc.records.push_back(std::move(rec));
        pos += byte_len;
    }
    if (pos < data.size()) {
        doc.raw_tail.assign(data.begin() + static_cast<std::ptrdiff_t>(pos), data.end());
    }
    return doc;
}

void parse_plus_comment_tolerant(EmfRecord& outer) {
    if (outer.type != kEmrComment || outer.payload.size() < 8) return;
    const std::uint32_t comment_size = read_le<std::uint32_t>(outer.payload, 0);
    if (read_le<std::uint32_t>(outer.payload, 4) != kPlusSignature) return;

    outer.is_plus_comment = true;
    outer.declared_comment_size = comment_size;
    const std::size_t avail = outer.payload.size() - 4;
    const std::size_t limit = std::min<std::size_t>(comment_size, avail);
    std::size_t pos = 8; // skip comment_size(4) + "EMF+"(4)
    const std::size_t end = 4 + limit;

    while (pos + 12 <= end) {
        const std::uint16_t type = read_le<std::uint16_t>(outer.payload, pos);
        const std::uint16_t flags = read_le<std::uint16_t>(outer.payload, pos + 2);
        const std::uint32_t full_size = read_le<std::uint32_t>(outer.payload, pos + 4);
        const std::uint32_t data_size = read_le<std::uint32_t>(outer.payload, pos + 8);
        if (full_size < 12 || full_size > end - pos) {
            break;
        }
        PlusRecord inner;
        inner.type = type;
        inner.flags = flags;
        inner.declared_size = full_size;
        inner.declared_data_size = data_size;
        const std::size_t body_len = std::min<std::size_t>(data_size, full_size - 12);
        inner.payload.assign(outer.payload.begin() + static_cast<std::ptrdiff_t>(pos + 12),
                             outer.payload.begin() + static_cast<std::ptrdiff_t>(pos + 12 + body_len));
        outer.plus_records.push_back(std::move(inner));
        pos += full_size;
    }
    if (pos < outer.payload.size()) {
        outer.plus_tail.assign(outer.payload.begin() + static_cast<std::ptrdiff_t>(pos),
                               outer.payload.end());
    }
}

EmfDoc parse_emf_tolerant(View data) {
    EmfDoc doc;
    std::size_t pos = 0;
    while (pos + 8 <= data.size()) {
        const std::uint32_t type = read_le<std::uint32_t>(data, pos);
        const std::uint32_t size = read_le<std::uint32_t>(data, pos + 4);
        if (size < 8 || size > data.size() - pos) {
            break;
        }
        EmfRecord rec;
        rec.type = type;
        rec.declared_size = size;
        rec.payload.assign(data.begin() + static_cast<std::ptrdiff_t>(pos + 8),
                           data.begin() + static_cast<std::ptrdiff_t>(pos + size));
        parse_plus_comment_tolerant(rec);
        doc.records.push_back(std::move(rec));
        pos += size;
    }
    if (pos < data.size()) {
        doc.raw_tail.assign(data.begin() + static_cast<std::ptrdiff_t>(pos), data.end());
    }
    return doc;
}

// ============================================================================
// Stage 1: Serialization with Controllable Fixup Policy
// ============================================================================

bool resolve_full_fixup(const MutateOptions& options, Rng& rng) noexcept {
    if (!options.allow_invalid) return true;
    if (options.fixup == FixupMode::Full) return true;
    if (options.fixup == FixupMode::Partial) return false;
    return rng.chance(4, 5); // 80% deep penetration, 20% container framing stress
}

Bytes serialize_wmf(const WmfDoc& doc, bool full_fixup, Rng& rng, std::size_t max_size) {
    std::size_t est = 40 + doc.raw_tail.size();
    for (const WmfRecord& rec : doc.records) est += 8 + rec.payload.size();
    Bytes out;
    out.reserve(std::min(est, max_size));
    std::size_t std_start = 0;
    if (doc.has_placeable && doc.placeable_header.size() == 22) {
        append_bytes(out, doc.placeable_header);
        std_start = 22;
    }
    if (doc.header.size() == 18) {
        append_bytes(out, doc.header);
    }

    std::uint32_t max_words = 3;
    std::optional<std::size_t> first_embedded_checksum_offset;

    for (const WmfRecord& rec : doc.records) {
        const std::size_t pad = (full_fixup && (rec.payload.size() & 1u)) ? 1u : 0u;
        const std::size_t body_size = rec.payload.size() + pad;
        if (out.size() + 6 + body_size > max_size) break;
        const std::size_t rec_start = out.size();
        const std::uint32_t actual_words = clamp_u32((6 + body_size) / 2);
        std::uint32_t written_words = full_fixup ? actual_words : rec.declared_words;
        if (!full_fixup && rng.chance(1, 6)) {
            written_words = rng.pick(kInteresting32);
        }
        push_le<std::uint32_t>(out, written_words);
        push_le<std::uint16_t>(out, rec.type);
        append_bytes(out, rec.payload);
        if (pad) out.push_back(0);
        max_words = std::max(max_words, actual_words);
        if (!first_embedded_checksum_offset && is_wmf_embedded_emf_escape(rec) && body_size >= 18) {
            first_embedded_checksum_offset = rec_start + 22;
        }
    }

    if (!doc.raw_tail.empty() && out.size() < max_size) {
        const std::size_t take = std::min(doc.raw_tail.size(), max_size - out.size());
        append_bytes(out, View(doc.raw_tail).first(take));
    }

    if (full_fixup && out.size() >= std_start + 18) {
        pad_to(out, 2);
        write_le<std::uint32_t>(out, std_start + 6, clamp_u32((out.size() - std_start) / 2));
        write_le<std::uint32_t>(out, std_start + 12, max_words);
        if (first_embedded_checksum_offset && *first_embedded_checksum_offset + 2 <= out.size()) {
            const std::uint16_t old_sum = read_le<std::uint16_t>(out, *first_embedded_checksum_offset);
            const std::uint16_t total = wmf_word_sum(View(out).subspan(std_start));
            write_le<std::uint16_t>(out, *first_embedded_checksum_offset,
                                    static_cast<std::uint16_t>((old_sum - total) & 0xFFFFu));
        }
        if (doc.has_placeable && out.size() >= 22) {
            const std::uint16_t check = wmf_xor_words(View(out).first(20));
            write_le<std::uint16_t>(out, 20, check);
        }
    } else if (!full_fixup && out.size() >= std_start + 18) {
        switch (rng.index(4)) {
        case 0:
            write_le<std::uint32_t>(out, std_start + 6, rng.pick(kInteresting32));
            break;
        case 1:
            write_le<std::uint32_t>(out, std_start + 12, rng.pick(kInteresting32));
            break;
        case 2:
            if (doc.has_placeable && out.size() >= 22) {
                write_le<std::uint16_t>(out, 20, static_cast<std::uint16_t>(read_le<std::uint16_t>(out, 20) ^ 0xFFFFu));
            }
            break;
        case 3:
            break; // leave header sizes stale after structural edits
        }
    }
    return out;
}

static void append_plus_records_into(
    Bytes& out, const EmfRecord& outer, bool full_fixup, Rng& rng, std::size_t max_bytes) {
    const std::size_t start = out.size();
    push_le<std::uint32_t>(out, kPlusSignature);

    for (const PlusRecord& plus : outer.plus_records) {
        const std::size_t data_size_sz = plus.payload.size();
        const std::size_t pad = full_fixup ? ((4u - (data_size_sz & 3u)) & 3u) : 0u;
        const std::size_t body_size = data_size_sz + pad;
        if ((out.size() - start) + 12 + body_size > max_bytes) break;
        const std::uint32_t data_size = clamp_u32(data_size_sz);
        const std::uint32_t actual_size = clamp_u32(12 + body_size);

        std::uint32_t written_size = full_fixup ? actual_size : plus.declared_size;
        std::uint32_t written_data_size = full_fixup ? data_size : plus.declared_data_size;
        if (!full_fixup && rng.chance(1, 5)) {
            if (rng.chance(1, 2)) {
                written_size = rng.pick(kInteresting32);
            } else {
                written_data_size = rng.pick(kInteresting32);
            }
        }
        push_le<std::uint16_t>(out, plus.type);
        push_le<std::uint16_t>(out, plus.flags);
        push_le<std::uint32_t>(out, written_size);
        push_le<std::uint32_t>(out, written_data_size);
        append_bytes(out, plus.payload);
        for (std::size_t p = 0; p < pad; ++p) out.push_back(0);
    }
    const std::size_t written = out.size() - start;
    if (!outer.plus_tail.empty() && written < max_bytes) {
        const std::size_t take = std::min(outer.plus_tail.size(), max_bytes - written);
        append_bytes(out, View(outer.plus_tail).first(take));
    }
}

Bytes serialize_plus_records(const EmfRecord& outer, bool full_fixup, Rng& rng, std::size_t max_bytes) {
    Bytes inner_stream;
    std::size_t est = 4 + outer.plus_tail.size();
    for (const PlusRecord& plus : outer.plus_records) est += 16 + plus.payload.size();
    inner_stream.reserve(std::min(est, max_bytes));
    append_plus_records_into(inner_stream, outer, full_fixup, rng, max_bytes);
    return inner_stream;
}

Bytes serialize_emf(const EmfDoc& doc, bool full_fixup, Rng& rng, std::size_t max_size) {
    std::size_t est = doc.raw_tail.size();
    for (const EmfRecord& rec : doc.records) {
        if (rec.is_plus_comment) {
            est += 16 + rec.plus_tail.size();
            for (const PlusRecord& plus : rec.plus_records) est += 16 + plus.payload.size();
        } else {
            est += 12 + rec.payload.size();
        }
    }
    Bytes out;
    out.reserve(std::min(est, max_size));
    std::uint32_t record_count = 0;

    for (const EmfRecord& rec : doc.records) {
        if (out.size() + 8 > max_size) break;
        const std::size_t budget = max_size - out.size() - 8;
        const std::size_t rec_start = out.size();

        if (rec.is_plus_comment) {
            if (budget < 8) break;
            push_le<std::uint32_t>(out, rec.type);
            push_le<std::uint32_t>(out, 0u); // placeholder for written_size
            const std::size_t comment_size_pos = out.size();
            push_le<std::uint32_t>(out, 0u); // placeholder for comment_size
            const std::size_t stream_start = out.size();
            append_plus_records_into(out, rec, full_fixup, rng, budget - 4);
            const std::size_t plus_stream_size = out.size() - stream_start;
            std::uint32_t comment_size = full_fixup ? clamp_u32(plus_stream_size) : rec.declared_comment_size;
            if (!full_fixup && rng.chance(1, 4)) {
                comment_size = rng.pick(kInteresting32);
            }
            write_le<std::uint32_t>(out, comment_size_pos, comment_size);
        } else {
            std::size_t take = rec.payload.size();
            if (take > budget) {
                if (record_count == 0) {
                    take = budget;
                } else {
                    break;
                }
            }
            push_le<std::uint32_t>(out, rec.type);
            push_le<std::uint32_t>(out, 0u); // placeholder for written_size
            append_bytes(out, View(rec.payload).first(take));
        }

        if (full_fixup) {
            const std::size_t body_len = out.size() - (rec_start + 8);
            const std::size_t pad = (4u - (body_len & 3u)) & 3u;
            for (std::size_t p = 0; p < pad; ++p) out.push_back(0);
        }
        const std::size_t total_rec_size = out.size() - rec_start;
        const std::uint32_t actual_size = clamp_u32(total_rec_size);
        if (full_fixup && rec.type == kEmrEof && total_rec_size >= 20) {
            write_le<std::uint32_t>(out, out.size() - 4, actual_size);
        }
        std::uint32_t written_size = full_fixup ? actual_size : rec.declared_size;
        if (!full_fixup && record_count > 0 && rng.chance(1, 6)) {
            written_size = rng.pick(kInteresting32);
        }
        write_le<std::uint32_t>(out, rec_start + 4, written_size);
        ++record_count;
    }

    if (!doc.raw_tail.empty() && out.size() < max_size) {
        const std::size_t take = std::min(doc.raw_tail.size(), max_size - out.size());
        append_bytes(out, View(doc.raw_tail).first(take));
    }

    if (out.size() >= 56 && read_le<std::uint32_t>(out, 0) == kEmrHeader) {
        if (full_fixup) {
            write_le<std::uint32_t>(out, 48, clamp_u32(out.size()));
            write_le<std::uint32_t>(out, 52, record_count);
        } else {
            switch (rng.index(4)) {
            case 0:
                write_le<std::uint32_t>(out, 48, rng.pick(kInteresting32));
                break;
            case 1:
                write_le<std::uint32_t>(out, 52, rng.pick(kInteresting32));
                break;
            case 2:
                if (out.size() >= 8) {
                    write_le<std::uint32_t>(out, 48, clamp_u32(out.size() - 4));
                }
                break;
            case 3:
                break; // leave stale header counts
            }
        }
    }
    return out;
}


void mutate_dib_header_semantic(Bytes& payload, std::size_t dib_offset, Rng& rng, bool allow_invalid) {
    if (!allow_invalid || dib_offset + 12 > payload.size()) return;
    const std::uint32_t header_size = read_le<std::uint32_t>(payload, dib_offset);
    if (header_size == 12u) {
        constexpr std::array<std::uint16_t, 8> kBitCounts = {0u, 1u, 4u, 8u, 16u, 24u, 32u, 64u};
        switch (rng.index(4)) {
        case 0: write_le<std::uint16_t>(payload, dib_offset + 4, rng.pick(kInterestingDim16)); break;
        case 1: write_le<std::uint16_t>(payload, dib_offset + 6, rng.pick(kInterestingDim16)); break;
        case 2: write_le<std::uint16_t>(payload, dib_offset + 8, rng.pick(kInteresting16)); break;
        case 3: write_le<std::uint16_t>(payload, dib_offset + 10, rng.pick(kBitCounts)); break;
        }
        return;
    }
    if (header_size < 40u || dib_offset + 40 > payload.size()) return;

    constexpr std::array<std::uint16_t, 8> kBitCounts = {0u, 1u, 4u, 8u, 16u, 24u, 32u, 64u};
    constexpr std::array<std::uint32_t, 10> kCompressions = {
        0u, 1u, 2u, 3u, 4u, 5u, 11u, 12u, 13u, 0xFFFFFFFFu
    };
    switch (rng.index(8)) {
    case 0: // biWidth
        write_le<std::uint32_t>(payload, dib_offset + 4, rng.pick(kInterestingDim32));
        break;
    case 1: { // biHeight (including top-down negative and INT32_MIN)
        const std::uint32_t cur = read_le<std::uint32_t>(payload, dib_offset + 8);
        const std::uint32_t val = rng.chance(1, 2)
            ? static_cast<std::uint32_t>(-static_cast<std::int32_t>(cur))
            : rng.pick(kInterestingDim32);
        write_le<std::uint32_t>(payload, dib_offset + 8, val);
        break;
    }
    case 2: // biPlanes
        write_le<std::uint16_t>(payload, dib_offset + 12, rng.pick(kInteresting16));
        break;
    case 3: // biBitCount
        write_le<std::uint16_t>(payload, dib_offset + 14, rng.pick(kBitCounts));
        break;
    case 4: // biCompression
        write_le<std::uint32_t>(payload, dib_offset + 16, rng.pick(kCompressions));
        break;
    case 5: // biSizeImage
        write_le<std::uint32_t>(payload, dib_offset + 20, rng.pick(kInterestingDim32));
        break;
    case 6: // biClrUsed / biClrImportant mismatch with palette
        write_le<std::uint32_t>(payload, dib_offset + (rng.chance(2, 3) ? 32u : 36u), rng.pick(kInteresting32));
        break;
    case 7: { // RLE4 / RLE8 control sequence injection when pixel bytes follow
        const std::size_t data_off = dib_offset + std::min<std::size_t>(header_size, payload.size() - dib_offset);
        if (data_off + 4 <= payload.size()) {
            const std::size_t pos = data_off + rng.index(payload.size() - data_off - 3);
            switch (rng.index(4)) {
            case 0: // Delta escape: 00 02 dx dy
                payload[pos] = 0x00u;
                payload[pos + 1] = 0x02u;
                payload[pos + 2] = rng.pick(kInteresting8);
                payload[pos + 3] = rng.pick(kInteresting8);
                break;
            case 1: // End of line / End of bitmap
                payload[pos] = 0x00u;
                payload[pos + 1] = rng.chance(1, 2) ? 0x00u : 0x01u;
                break;
            case 2: // Max run-length repeat
                payload[pos] = 0xFFu;
                payload[pos + 1] = rng.pick(kInteresting8);
                break;
            case 3: // Absolute mode long count
                payload[pos] = 0x00u;
                payload[pos + 1] = rng.chance(1, 2) ? 0xFFu : 0x03u;
                break;
            }
        }
        break;
    }
    }
}


} // namespace metafile::detail

namespace metafile {

using namespace detail;

SampleFormat detect_sample_format(std::span<const std::uint8_t> data) noexcept {
    const ContainerKind kind = detect_container(data);
    switch (kind) {
    case ContainerKind::Wmf:
        return SampleFormat::Wmf;
    case ContainerKind::PlaceableWmf:
        return SampleFormat::PlaceableWmf;
    case ContainerKind::Emf: {
        std::size_t pos = 0;
        std::size_t scanned = 0;
        while (pos + 8 <= data.size() && scanned < 256) {
            const std::uint32_t type = read_le<std::uint32_t>(data, pos);
            const std::uint32_t size = read_le<std::uint32_t>(data, pos + 4);
            if (size < 8 || size > data.size() - pos) break;
            if (type == kEmrComment && size >= 16 && read_le<std::uint32_t>(data, pos + 12) == kPlusSignature) {
                return SampleFormat::EmfPlus;
            }
            pos += size;
            ++scanned;
        }
        return SampleFormat::Emf;
    }
    default:
        return SampleFormat::Unknown;
    }
}

RecordPool::RecordPool() : impl_(std::make_unique<Impl>()) {}
RecordPool::~RecordPool() = default;
RecordPool::RecordPool(RecordPool&&) noexcept = default;
RecordPool& RecordPool::operator=(RecordPool&&) noexcept = default;

std::size_t RecordPool::wmf_count() const noexcept {
    return impl_ ? impl_->wmf_records.size() : 0u;
}

std::size_t RecordPool::emf_count() const noexcept {
    return impl_ ? impl_->emf_records.size() : 0u;
}

std::size_t RecordPool::plus_count() const noexcept {
    return impl_ ? impl_->plus_records.size() : 0u;
}

void RecordPool::add_sample(std::span<const std::uint8_t> data) {
    if (!impl_ || data.empty()) return;
    const ContainerKind kind = detect_container(data);
    if (kind == ContainerKind::Wmf || kind == ContainerKind::PlaceableWmf) {
        if (impl_->wmf_records.size() >= Impl::kMaxWmfRecords &&
            impl_->wmf_creators.size() >= Impl::kMaxWmfRecords / 4) {
            return;
        }
        WmfDoc doc = parse_wmf_tolerant(data, kind == ContainerKind::PlaceableWmf);
        for (auto& rec : doc.records) {
            if (rec.type == kWmfEof || rec.payload.size() > Impl::kMaxRecordPayload) continue;
            if (is_wmf_create_object(rec.type) && impl_->wmf_creators.size() < Impl::kMaxWmfRecords / 4) {
                impl_->wmf_creators.push_back(rec);
            }
            if (impl_->wmf_records.size() < Impl::kMaxWmfRecords) {
                impl_->wmf_records.push_back(std::move(rec));
            }
        }
        return;
    }

    if (kind == ContainerKind::Emf) {
        if (impl_->emf_records.size() >= Impl::kMaxEmfRecords &&
            impl_->plus_records.size() >= Impl::kMaxPlusRecords) {
            return;
        }
        EmfDoc doc = parse_emf_tolerant(data);
        for (auto& rec : doc.records) {
            if (rec.type == kEmrHeader || rec.type == kEmrEof) continue;
            if (rec.is_plus_comment) {
                for (auto& plus : rec.plus_records) {
                    if (plus.type == kPlusHeader || plus.type == kPlusEof) continue;
                    if (plus.payload.size() > Impl::kMaxRecordPayload) continue;
                    if (plus.type == kPlusObject && (plus.flags & kPlusFlagContinued) == 0 &&
                        impl_->plus_objects.size() < Impl::kMaxPlusRecords / 4) {
                        impl_->plus_objects.push_back(plus);
                    }
                    if (impl_->plus_records.size() < Impl::kMaxPlusRecords) {
                        impl_->plus_records.push_back(std::move(plus));
                    }
                }
                continue;
            }
            if (rec.payload.size() > Impl::kMaxRecordPayload) continue;
            if (is_emf_create_object(rec.type) && rec.payload.size() >= 4 &&
                impl_->emf_creators.size() < Impl::kMaxEmfRecords / 4) {
                impl_->emf_creators.push_back(rec);
            }
            if (impl_->emf_records.size() < Impl::kMaxEmfRecords) {
                impl_->emf_records.push_back(std::move(rec));
            }
        }
    }
}


} // namespace metafile
