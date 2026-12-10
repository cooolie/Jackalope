#include "metafile_fuzz_detail.h"

namespace metafile::detail {

Bytes mutate_internal(View seed, const MutateOptions& options, Rng& rng, std::uint32_t depth) {
    const std::size_t max_size = std::max<std::size_t>(64, options.max_size);
    const std::uint32_t min_steps = std::max<std::uint32_t>(1, options.min_steps);
    const std::uint32_t max_steps = std::max(min_steps, options.max_steps);
    const std::uint32_t steps = static_cast<std::uint32_t>(rng.range(min_steps, max_steps));
    const bool full_fixup = resolve_full_fixup(options, rng);

    const ContainerKind kind = detect_container(seed);
    if (kind == ContainerKind::Wmf || kind == ContainerKind::PlaceableWmf) {
        WmfDoc doc = parse_wmf_tolerant(seed, kind == ContainerKind::PlaceableWmf);
        for (std::uint32_t step = 0; step < steps; ++step) {
            mutate_wmf_step(doc, options, rng, depth);
        }
        Bytes out = serialize_wmf(doc, full_fixup, rng, max_size);
        if (!full_fixup && options.allow_invalid && out.size() > 8 && rng.chance(1, 6)) {
            out.resize(rng.range(1, out.size() - 1)); // Mid-file truncation
        }
        return out;
    }

    if (kind == ContainerKind::Emf) {
        EmfDoc doc = parse_emf_tolerant(seed);
        for (std::uint32_t step = 0; step < steps; ++step) {
            mutate_emf_step(doc, options, rng, depth);
        }
        Bytes out = serialize_emf(doc, full_fixup, rng, max_size);
        if (!full_fixup && options.allow_invalid && out.size() > 16 && rng.chance(1, 6)) {
            out.resize(rng.range(1, out.size() - 1)); // Mid-file truncation
        }
        return out;
    }

    Bytes raw(seed.begin(), seed.end());
    if (raw.size() > max_size) raw.resize(max_size);
    mutate_bytes_havoc(raw, rng, max_size);
    return raw;
}


} // namespace metafile::detail

namespace metafile {

using namespace detail;

std::vector<std::uint8_t> mutate_one(
    std::span<const std::uint8_t> seed,
    const MutateOptions& options) {
    Rng rng(options.rng_seed);
    return mutate_internal(seed, options, rng, 0);
}

std::vector<std::uint8_t> crossover(
    std::span<const std::uint8_t> seed_a,
    std::span<const std::uint8_t> seed_b,
    const MutateOptions& options) {
    Rng rng(options.rng_seed);
    const std::size_t max_size = std::max<std::size_t>(64, options.max_size);
    const bool full_fixup = resolve_full_fixup(options, rng);
    const ContainerKind kind_a = detect_container(seed_a);
    const ContainerKind kind_b = detect_container(seed_b);

    const bool a_is_wmf = (kind_a == ContainerKind::Wmf || kind_a == ContainerKind::PlaceableWmf);
    const bool b_is_wmf = (kind_b == ContainerKind::Wmf || kind_b == ContainerKind::PlaceableWmf);

    if (a_is_wmf && b_is_wmf) {
        WmfDoc doc_a = parse_wmf_tolerant(seed_a, kind_a == ContainerKind::PlaceableWmf);
        WmfDoc doc_b = parse_wmf_tolerant(seed_b, kind_b == ContainerKind::PlaceableWmf);
        const std::size_t count_a = (!doc_a.records.empty() && doc_a.records.back().type == kWmfEof)
            ? doc_a.records.size() - 1 : doc_a.records.size();
        const std::size_t count_b = (!doc_b.records.empty() && doc_b.records.back().type == kWmfEof)
            ? doc_b.records.size() - 1 : doc_b.records.size();
        if (count_b >= 1) {
            const std::size_t src = rng.index(count_b);
            const std::size_t len = rng.range(1, std::min<std::size_t>(8, count_b - src));
            const std::size_t dst = rng.index(count_a + 1);
            std::vector<WmfRecord> splice;
            // Carry up to 3 preceding object-creation records from doc_b so spliced draws have live objects
            for (std::size_t i = 0; i < src && splice.size() < 3; ++i) {
                if (is_wmf_create_object(doc_b.records[i].type)) {
                    splice.push_back(doc_b.records[i]);
                }
            }
            for (std::size_t i = src; i < src + len; ++i) {
                splice.push_back(doc_b.records[i]);
            }
            if (count_a >= 1 && rng.chance(1, 2)) {
                const std::size_t del = rng.range(1, std::min<std::size_t>(4, count_a - std::min(dst, count_a - 1)));
                const std::size_t erase_pos = std::min(dst, count_a - del);
                doc_a.records.erase(doc_a.records.begin() + static_cast<std::ptrdiff_t>(erase_pos),
                                    doc_a.records.begin() + static_cast<std::ptrdiff_t>(erase_pos + del));
                doc_a.records.insert(doc_a.records.begin() + static_cast<std::ptrdiff_t>(erase_pos),
                                     std::make_move_iterator(splice.begin()),
                                     std::make_move_iterator(splice.end()));
            } else {
                doc_a.records.insert(doc_a.records.begin() + static_cast<std::ptrdiff_t>(dst),
                                     std::make_move_iterator(splice.begin()),
                                     std::make_move_iterator(splice.end()));
            }
        }
        return serialize_wmf(doc_a, full_fixup, rng, max_size);
    }

    if (kind_a == ContainerKind::Emf && kind_b == ContainerKind::Emf) {
        EmfDoc doc_a = parse_emf_tolerant(seed_a);
        EmfDoc doc_b = parse_emf_tolerant(seed_b);
        const std::size_t start_a = (!doc_a.records.empty() && doc_a.records.front().type == kEmrHeader) ? 1u : 0u;
        const std::size_t end_a = (!doc_a.records.empty() && doc_a.records.back().type == kEmrEof)
            ? doc_a.records.size() - 1 : doc_a.records.size();
        const std::size_t start_b = (!doc_b.records.empty() && doc_b.records.front().type == kEmrHeader) ? 1u : 0u;
        const std::size_t end_b = (!doc_b.records.empty() && doc_b.records.back().type == kEmrEof)
            ? doc_b.records.size() - 1 : doc_b.records.size();

        // Collect EMF+ inner records from doc_b if both have EMF+
        std::vector<std::size_t> plus_a;
        std::vector<PlusRecord> plus_pool_b;
        for (std::size_t idx = 0; idx < doc_a.records.size(); ++idx) {
            if (doc_a.records[idx].is_plus_comment && !doc_a.records[idx].plus_records.empty()) {
                plus_a.push_back(idx);
            }
        }
        for (const EmfRecord& rec : doc_b.records) {
            if (!rec.is_plus_comment) continue;
            for (const PlusRecord& plus : rec.plus_records) {
                if (plus.type != kPlusHeader && plus.type != kPlusEof) {
                    plus_pool_b.push_back(plus);
                }
            }
        }

        if (!plus_a.empty() && !plus_pool_b.empty() && rng.chance(1, 2)) {
            auto& target_inner = doc_a.records[rng.pick(plus_a)].plus_records;
            const std::size_t src = rng.index(plus_pool_b.size());
            const std::size_t len = rng.range(1, std::min<std::size_t>(6, plus_pool_b.size() - src));
            const std::size_t dst = rng.index(target_inner.size() + 1);
            // Carry matching EmfPlusObject definitions for ObjectIDs referenced in the spliced slice
            std::vector<std::uint8_t> needed_ids;
            for (std::size_t i = src; i < src + len; ++i) {
                if (plus_pool_b[i].type != kPlusObject) {
                    const std::uint8_t id = static_cast<std::uint8_t>(plus_pool_b[i].flags & 0x3Fu);
                    if (std::ranges::find(needed_ids, id) == needed_ids.end()) {
                        needed_ids.push_back(id);
                    }
                }
            }
            std::vector<PlusRecord> splice;
            for (const std::uint8_t id : needed_ids) {
                for (std::size_t i = 0; i < src; ++i) {
                    if (plus_pool_b[i].type == kPlusObject &&
                        (plus_pool_b[i].flags & kPlusFlagContinued) == 0 &&
                        static_cast<std::uint8_t>(plus_pool_b[i].flags & 0x3Fu) == id) {
                        splice.push_back(plus_pool_b[i]);
                        break;
                    }
                }
                if (splice.size() >= 4) break;
            }
            for (std::size_t i = src; i < src + len; ++i) {
                splice.push_back(plus_pool_b[i]);
            }
            target_inner.insert(target_inner.begin() + static_cast<std::ptrdiff_t>(dst),
                                std::make_move_iterator(splice.begin()),
                                std::make_move_iterator(splice.end()));
        } else if (end_b > start_b) {
            const std::size_t src = start_b + rng.index(end_b - start_b);
            const std::size_t len = rng.range(1, std::min<std::size_t>(6, end_b - src));
            const std::size_t dst = start_a + rng.index(end_a > start_a ? (end_a - start_a + 1) : 1u);
            // Carry matching EMF object-creation records for ihObjects referenced in the spliced slice
            std::vector<std::uint32_t> needed_handles;
            for (std::size_t i = src; i < src + len; ++i) {
                const EmfRecord& rec = doc_b.records[i];
                if ((rec.type == kEmrSelectObject || rec.type == kEmrDeleteObject) && rec.payload.size() >= 4) {
                    const std::uint32_t ih = read_le<std::uint32_t>(rec.payload, 0);
                    if ((ih & 0x80000000u) == 0 && ih != 0 &&
                        std::ranges::find(needed_handles, ih) == needed_handles.end()) {
                        needed_handles.push_back(ih);
                    }
                }
            }
            std::vector<EmfRecord> splice;
            for (const std::uint32_t ih : needed_handles) {
                for (std::size_t i = start_b; i < src; ++i) {
                    const EmfRecord& rec = doc_b.records[i];
                    if (is_emf_create_object(rec.type) && rec.payload.size() >= 4 &&
                        read_le<std::uint32_t>(rec.payload, 0) == ih) {
                        splice.push_back(rec);
                        break;
                    }
                }
                if (splice.size() >= 4) break;
            }
            for (std::size_t i = src; i < src + len; ++i) {
                splice.push_back(doc_b.records[i]);
            }
            doc_a.records.insert(doc_a.records.begin() + static_cast<std::ptrdiff_t>(dst),
                                 std::make_move_iterator(splice.begin()),
                                 std::make_move_iterator(splice.end()));
        }
        return serialize_emf(doc_a, full_fixup, rng, max_size);
    }

    // Fallback raw splice
    Bytes out;
    if (!seed_a.empty()) {
        const std::size_t cut_a = rng.range(1, seed_a.size());
        append_bytes(out, seed_a.first(cut_a));
    }
    if (!seed_b.empty() && out.size() < max_size) {
        const std::size_t cut_b = rng.index(seed_b.size());
        const std::size_t take = std::min(seed_b.size() - cut_b, max_size - out.size());
        append_bytes(out, seed_b.subspan(cut_b, take));
    }
    if (out.empty()) {
        out = mutate_internal(seed_a, options, rng, 0);
    }
    return out;
}


struct RecordMinimizeSession::Impl {
    static constexpr std::size_t kMaxSteps = 192;

    enum class Stage {
        Outer,
        PlusInner,
        Done,
    };

    ContainerKind kind = ContainerKind::Unknown;
    WmfDoc wmf_doc;
    EmfDoc emf_doc;
    std::size_t max_size = 1u << 20;
    Stage stage = Stage::Done;
    std::size_t chunk_size = 4;
    std::size_t cursor = 0;
    std::size_t plus_outer_idx = 0;
    std::size_t steps_used = 0;

    // Backup of the last proposed deletion so reject() can restore it
    bool has_pending = false;
    std::size_t pending_pos = 0;
    std::size_t pending_outer_idx = 0;
    bool pending_removed_empty_comment = false;
    std::vector<WmfRecord> backup_wmf;
    std::vector<EmfRecord> backup_emf;
    std::vector<PlusRecord> backup_plus;
    EmfRecord backup_comment;

    void advance_after_reject() {
        cursor += chunk_size;
    }

    bool propose_wmf(std::vector<std::uint8_t>& out) {
        while (stage == Stage::Outer) {
            const std::size_t editable = (!wmf_doc.records.empty() && wmf_doc.records.back().type == kWmfEof)
                ? wmf_doc.records.size() - 1
                : wmf_doc.records.size();
            if (editable == 0) {
                stage = Stage::Done;
                return false;
            }
            if (cursor >= editable) {
                if (chunk_size > 1) {
                    chunk_size /= 2;
                    cursor = 0;
                    continue;
                }
                stage = Stage::Done;
                return false;
            }
            const std::size_t len = std::min(chunk_size, editable - cursor);
            backup_wmf.assign(
                wmf_doc.records.begin() + static_cast<std::ptrdiff_t>(cursor),
                wmf_doc.records.begin() + static_cast<std::ptrdiff_t>(cursor + len));
            wmf_doc.records.erase(
                wmf_doc.records.begin() + static_cast<std::ptrdiff_t>(cursor),
                wmf_doc.records.begin() + static_cast<std::ptrdiff_t>(cursor + len));
            pending_pos = cursor;
            has_pending = true;
            Rng rng(0x12345678ull);
            out = serialize_wmf(wmf_doc, /*full_fixup=*/true, rng, max_size);
            return !out.empty();
        }
        return false;
    }

    bool propose_emf(std::vector<std::uint8_t>& out) {
        while (stage != Stage::Done) {
            if (stage == Stage::Outer) {
                const std::size_t first = (!emf_doc.records.empty() && emf_doc.records.front().type == kEmrHeader) ? 1u : 0u;
                const std::size_t end = (!emf_doc.records.empty() && emf_doc.records.back().type == kEmrEof)
                    ? emf_doc.records.size() - 1
                    : emf_doc.records.size();
                const std::size_t editable = end > first ? (end - first) : 0u;
                if (editable == 0 || cursor >= editable) {
                    if (editable > 0 && chunk_size > 1) {
                        chunk_size /= 2;
                        cursor = 0;
                        continue;
                    }
                    stage = Stage::PlusInner;
                    plus_outer_idx = 0;
                    chunk_size = 4;
                    cursor = 0;
                    continue;
                }
                const std::size_t pos = first + cursor;
                const std::size_t len = std::min(chunk_size, end - pos);
                backup_emf.assign(
                    emf_doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                    emf_doc.records.begin() + static_cast<std::ptrdiff_t>(pos + len));
                emf_doc.records.erase(
                    emf_doc.records.begin() + static_cast<std::ptrdiff_t>(pos),
                    emf_doc.records.begin() + static_cast<std::ptrdiff_t>(pos + len));
                pending_pos = pos;
                has_pending = true;
                Rng rng(0x12345678ull);
                out = serialize_emf(emf_doc, /*full_fixup=*/true, rng, max_size);
                return !out.empty();
            }

            if (stage == Stage::PlusInner) {
                while (plus_outer_idx < emf_doc.records.size() &&
                       (!emf_doc.records[plus_outer_idx].is_plus_comment ||
                        emf_doc.records[plus_outer_idx].plus_records.empty())) {
                    ++plus_outer_idx;
                    cursor = 0;
                    chunk_size = 4;
                }
                if (plus_outer_idx >= emf_doc.records.size()) {
                    stage = Stage::Done;
                    return false;
                }
                auto& inner = emf_doc.records[plus_outer_idx].plus_records;
                // Advance cursor past protected header/EOF records
                while (cursor < inner.size() &&
                       (inner[cursor].type == kPlusHeader || inner[cursor].type == kPlusEof)) {
                    ++cursor;
                }
                if (cursor >= inner.size()) {
                    if (chunk_size > 1) {
                        chunk_size /= 2;
                        cursor = 0;
                        continue;
                    }
                    ++plus_outer_idx;
                    cursor = 0;
                    chunk_size = 4;
                    continue;
                }
                std::size_t len = 0;
                while (len < chunk_size && cursor + len < inner.size() &&
                       inner[cursor + len].type != kPlusHeader && inner[cursor + len].type != kPlusEof) {
                    ++len;
                }
                if (len == 0) {
                    ++cursor;
                    continue;
                }
                backup_plus.assign(
                    inner.begin() + static_cast<std::ptrdiff_t>(cursor),
                    inner.begin() + static_cast<std::ptrdiff_t>(cursor + len));
                inner.erase(
                    inner.begin() + static_cast<std::ptrdiff_t>(cursor),
                    inner.begin() + static_cast<std::ptrdiff_t>(cursor + len));
                pending_outer_idx = plus_outer_idx;
                pending_pos = cursor;
                pending_removed_empty_comment = false;
                if (inner.empty()) {
                    backup_comment = std::move(emf_doc.records[plus_outer_idx]);
                    emf_doc.records.erase(emf_doc.records.begin() + static_cast<std::ptrdiff_t>(plus_outer_idx));
                    pending_removed_empty_comment = true;
                }
                has_pending = true;
                Rng rng(0x12345678ull);
                out = serialize_emf(emf_doc, /*full_fixup=*/true, rng, max_size);
                return !out.empty();
            }
        }
        return false;
    }
};

RecordMinimizeSession::RecordMinimizeSession(
    std::span<const std::uint8_t> sample,
    std::size_t max_size)
    : impl_(std::make_unique<Impl>()) {
    impl_->max_size = std::max<std::size_t>(64, max_size);
    impl_->kind = detect_container(sample);
    if (impl_->kind == ContainerKind::Wmf || impl_->kind == ContainerKind::PlaceableWmf) {
        impl_->wmf_doc = parse_wmf_tolerant(sample, impl_->kind == ContainerKind::PlaceableWmf);
        if (impl_->wmf_doc.records.size() > 1) {
            impl_->stage = Impl::Stage::Outer;
            impl_->chunk_size = impl_->wmf_doc.records.size() > 16 ? 4u : 1u;
        }
    } else if (impl_->kind == ContainerKind::Emf) {
        impl_->emf_doc = parse_emf_tolerant(sample);
        if (impl_->emf_doc.records.size() > 2) {
            impl_->stage = Impl::Stage::Outer;
            impl_->chunk_size = impl_->emf_doc.records.size() > 16 ? 4u : 1u;
        }
    }
}

RecordMinimizeSession::~RecordMinimizeSession() = default;
RecordMinimizeSession::RecordMinimizeSession(RecordMinimizeSession&&) noexcept = default;
RecordMinimizeSession& RecordMinimizeSession::operator=(RecordMinimizeSession&&) noexcept = default;

bool RecordMinimizeSession::is_supported() const noexcept {
    return impl_ && impl_->stage != Impl::Stage::Done;
}

bool RecordMinimizeSession::next_candidate(std::vector<std::uint8_t>& out) {
    if (!impl_ || impl_->stage == Impl::Stage::Done || impl_->steps_used >= Impl::kMaxSteps) {
        return false;
    }
    ++impl_->steps_used;
    if (impl_->kind == ContainerKind::Wmf || impl_->kind == ContainerKind::PlaceableWmf) {
        return impl_->propose_wmf(out);
    }
    if (impl_->kind == ContainerKind::Emf) {
        return impl_->propose_emf(out);
    }
    return false;
}

void RecordMinimizeSession::accept() {
    if (!impl_ || !impl_->has_pending) return;
    impl_->has_pending = false;
    impl_->backup_wmf.clear();
    impl_->backup_emf.clear();
    impl_->backup_plus.clear();
    if (impl_->pending_removed_empty_comment) {
        impl_->pending_removed_empty_comment = false;
        impl_->cursor = 0;
        impl_->chunk_size = 4;
    }
    // Keep cursor at same index so next deletion inspects the shifted record
}

void RecordMinimizeSession::reject() {
    if (!impl_ || !impl_->has_pending) return;
    impl_->has_pending = false;
    if (impl_->kind == ContainerKind::Wmf || impl_->kind == ContainerKind::PlaceableWmf) {
        impl_->wmf_doc.records.insert(
            impl_->wmf_doc.records.begin() + static_cast<std::ptrdiff_t>(impl_->pending_pos),
            std::make_move_iterator(impl_->backup_wmf.begin()),
            std::make_move_iterator(impl_->backup_wmf.end()));
        impl_->backup_wmf.clear();
    } else if (impl_->kind == ContainerKind::Emf) {
        if (impl_->stage == Impl::Stage::Outer) {
            impl_->emf_doc.records.insert(
                impl_->emf_doc.records.begin() + static_cast<std::ptrdiff_t>(impl_->pending_pos),
                std::make_move_iterator(impl_->backup_emf.begin()),
                std::make_move_iterator(impl_->backup_emf.end()));
            impl_->backup_emf.clear();
        } else if (impl_->stage == Impl::Stage::PlusInner) {
            if (impl_->pending_removed_empty_comment) {
                impl_->emf_doc.records.insert(
                    impl_->emf_doc.records.begin() + static_cast<std::ptrdiff_t>(impl_->pending_outer_idx),
                    std::move(impl_->backup_comment));
                impl_->pending_removed_empty_comment = false;
            }
            auto& inner = impl_->emf_doc.records[impl_->pending_outer_idx].plus_records;
            inner.insert(
                inner.begin() + static_cast<std::ptrdiff_t>(impl_->pending_pos),
                std::make_move_iterator(impl_->backup_plus.begin()),
                std::make_move_iterator(impl_->backup_plus.end()));
            impl_->backup_plus.clear();
        }
    }
    impl_->advance_after_reject();
}

} // namespace metafile
