package com.llm.injection.fuzzer.memory;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;

import com.llm.injection.fuzzer.model.Dbms;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Lớp nghiệp vụ memory — recall()/record() trên {@link SqliteStore}.
 *
 * <p><b>Code-enforced</b>: chỉ {@code TaskController} gọi (recall đầu task,
 * record khi oracle chốt); không có tool memory cho LLM. Dedup theo signature + technique.</p>
 */
public final class KnowledgeBase {

    private final SqliteStore store;

    public KnowledgeBase(SqliteStore store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * Ghi finding (controller gọi khi oracle chốt). Upsert signature, rồi dedup: bỏ qua nếu đã có
     * finding cùng {@code sig_hash} + cùng technique. Trả về {@code true} nếu thực sự ghi mới.
     */
    public synchronized boolean record(ContextSignature sig, FindingRecord rec) {
        Objects.requireNonNull(sig, "sig");
        Objects.requireNonNull(rec, "rec");
        store.upsertSignature(sig);
        boolean duplicate = store.findingsForSig(rec.sigHash()).stream()
                .anyMatch(r -> r.finding().technique() == rec.finding().technique());
        if (duplicate) {
            // Gặp lại mục tiêu đã biết → tăng Hits + cập nhật last-seen (design: cột Hits).
            store.bumpHit(rec.sigHash(), rec.finding().technique(), rec.recordedAtEpochMs());
            return false;
        }
        store.insertFinding(rec);
        return true;
    }

    /**
     * Ghi một kết quả âm (not-vulnerable) cho signature — để Memory hiển thị "đã quét, không dính"
     * (design). Không ghi nếu sig đã có finding chốt (đã biết vulnerable); nếu đã có negative thì tăng
     * Hits. Negative không ảnh hưởng {@link #recall} (recall chỉ trả confirmed).
     */
    public synchronized boolean recordNegative(ContextSignature sig, FindingRecord rec) {
        Objects.requireNonNull(sig, "sig");
        Objects.requireNonNull(rec, "rec");
        store.upsertSignature(sig);
        List<FindingRecord> existing = store.findingsForSig(rec.sigHash());
        if (existing.stream().anyMatch(r -> isConfirmed(r.outcome()))) {
            return false; // đã biết vulnerable → bỏ negative
        }
        FindingRecord prevNeg = existing.stream().filter(r -> !isConfirmed(r.outcome()))
                .findFirst().orElse(null);
        if (prevNeg != null) {
            store.bumpHit(rec.sigHash(), prevNeg.finding().technique(), rec.recordedAtEpochMs());
            return false;
        }
        store.insertFinding(rec);
        return true;
    }

    /** Fast-path exact: chỉ finding đã chốt cho signature này (negative bị loại). */
    public List<FindingRecord> recall(ContextSignature sig) {
        Objects.requireNonNull(sig, "sig");
        return store.findingsForSig(sig.sigHash()).stream()
                .filter(r -> isConfirmed(r.outcome()))
                .collect(Collectors.toList());
    }

    private static boolean isConfirmed(String outcome) {
        return outcome != null && outcome.toLowerCase(Locale.ROOT).contains("confirm");
    }

    /** Recall gần đúng v1: khớp đặc trưng vuln_type + dbms + technique. */
    public List<FindingRecord> recallSimilar(VulnType vulnType, Dbms dbms, Technique technique) {
        return store.findingsByFeature(vulnType, dbms, technique);
    }

    /**
     * Bài học tổng quát cho một ngữ cảnh param (path+method+param+type, bỏ host) — để agent tự học
     * xuyên các lần chạy / target khác host. Trả cả confirmed lẫn negative (tầng trên tóm tắt cho LLM);
     * oracle vẫn là chân lý nên đây là "kinh nghiệm", không phải ép kết quả.
     */
    public List<FindingRecord> recallLessons(ContextSignature sig) {
        Objects.requireNonNull(sig, "sig");
        return store.findingsForParamContext(sig.path(), sig.method(), sig.paramName(),
                sig.paramType().name());
    }

    /**
     * Ghi một INSIGHT ngôn ngữ do LLM tự đúc kết sau task (Reflexion/ExpeL) cho ngữ cảnh param của {@code
     * sig} (host-free). {@code outcome} = "success" (chốt được, kèm technique+payload) / "failure" (loại trừ
     * được gì, nên thử gì). Dedup theo (ctx, text) → bump hits. Oracle vẫn là chân lý; đây là kinh nghiệm.
     */
    public synchronized boolean recordLesson(ContextSignature sig, String text, String outcome,
            String technique, String dbms) {
        Objects.requireNonNull(sig, "sig");
        if (text == null || text.isBlank()) {
            return false;
        }
        String clipped = text.trim().length() > 300 ? text.trim().substring(0, 300) : text.trim();
        boolean isNew = store.insertLesson(ctxKey(sig), clipped,
                outcome == null || outcome.isBlank() ? "note" : outcome.trim(),
                technique == null ? "" : technique.toLowerCase(Locale.ROOT),
                dbms == null ? "" : dbms.toLowerCase(Locale.ROOT),
                System.currentTimeMillis());
        // CONSOLIDATION: gộp near-dup success cùng (technique,dbms) khi ctx phình >6 insight (RecMem ngưỡng ~5-6).
        store.consolidateLessons(ctxKey(sig), 6);
        return isNew;
    }

    /** Recall các insight (host-free) cho ngữ cảnh param của {@code sig} — ưu tiên importance×recency, cap {@code limit}. */
    public List<String> recallInsights(ContextSignature sig, int limit) {
        Objects.requireNonNull(sig, "sig");
        return store.lessonsForParamContext(ctxKey(sig), limit);
    }

    /**
     * Recall insight có cấu trúc (technique/dbms) để controller CREDIT cuối task — không hiển thị cho LLM.
     */
    public List<SqliteStore.Lesson> recallLessonRefs(ContextSignature sig, int limit) {
        Objects.requireNonNull(sig, "sig");
        return store.recallLessonRefs(ctxKey(sig), limit);
    }

    /**
     * CREDIT nối đất bằng ORACLE (chống reward-inflation — tín hiệu execution-based, độc lập self-grade):
     * với mỗi insight đã RECALL run này, nếu kỹ thuật nó khuyên được oracle chốt → reinforce (+1); nếu kỹ
     * thuật đó bị oracle trượt, hoặc dbms nó khuyên ≠ dbms sống → demote (−1), về 0 → PRUNE. Trả số bị prune.
     */
    public int creditRecalledLessons(List<SqliteStore.Lesson> recalled,
            java.util.Set<String> confirmedTechniques, java.util.Set<String> failedTechniques,
            String liveDbms) {
        if (recalled == null || recalled.isEmpty()) {
            return 0;
        }
        long now = System.currentTimeMillis();
        int pruned = 0;
        String live = liveDbms == null ? "" : liveDbms.toLowerCase(Locale.ROOT);
        for (SqliteStore.Lesson l : recalled) {
            // Chỉ credit insight "success" (khuyên dùng kỹ thuật X) — verify được bằng oracle. Insight
            // "failure" là guardrail (cảnh báo) → giữ nguyên, để recall luôn hiện (không credit, tránh murky).
            if (!"success".equalsIgnoreCase(l.outcome)) {
                continue;
            }
            String tech = l.technique == null ? "" : l.technique;
            boolean confirmed = !tech.isEmpty() && confirmedTechniques != null
                    && confirmedTechniques.contains(tech);
            boolean failed = !tech.isEmpty() && failedTechniques != null
                    && failedTechniques.contains(tech);
            boolean dbmsWrong = !l.dbms.isEmpty() && !live.isEmpty() && !l.dbms.equals(live);
            if (confirmed) {
                store.reinforceLesson(l.id, now); // oracle chốt kỹ thuật insight khuyên → +1
            } else if (failed || dbmsWrong) {
                if (store.demoteLesson(l.id)) { // oracle trượt / dbms sống khác → −1, về 0 → PRUNE
                    pruned++;
                }
            }
            // không rõ (chưa thử kỹ thuật đó / dbms khớp hoặc không rõ) → giữ nguyên (bảo thủ, AEL/EDGE)
        }
        return pruned;
    }

    /** Khoá insight pool: path|method|param|type — bỏ host (transfer xuyên target), khớp recallLessons. */
    private static String ctxKey(ContextSignature sig) {
        return sig.path() + "|" + sig.method() + "|" + sig.paramName() + "|" + sig.paramType().name();
    }

    /** Duyệt toàn bộ memory (mới nhất trước) — cho UI Memory, không phải tool LLM. */
    public List<FindingRecord> all(int limit) {
        return store.allFindings(limit);
    }

    /** Xóa finding cũ hơn {@code days} ngày (retention). Trả số dòng xóa. */
    public int prune(int days) {
        return store.pruneOlderThan(days);
    }

    /** Xóa một bản ghi memory theo sig + technique (UI Memory → Delete). Trả số dòng xóa. */
    public int delete(String sigHash, com.llm.injection.fuzzer.model.Technique technique) {
        return store.deleteFinding(sigHash, technique);
    }

    /** Xóa toàn bộ memory (UI Memory → Clear all). Trả số dòng xóa. */
    public int deleteAll() {
        return store.deleteAllFindings();
    }
}
