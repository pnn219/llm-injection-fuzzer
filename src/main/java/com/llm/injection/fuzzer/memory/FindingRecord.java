package com.llm.injection.fuzzer.memory;

import java.util.Objects;

import com.llm.injection.fuzzer.model.Finding;

/**
 * Bản ghi finding gắn vào một signature (bảng finding: payload + chiến thuật + bằng chứng
 * + kết quả + timestamps).
 *
 * <p>Bất biến. Gói {@link Finding} (đã chứa payload/tacticSteps/evidence/dbms/technique) + liên kết
 * {@code sigHash} tới {@link ContextSignature} + {@code outcome} + thời điểm ghi. {@code SqliteStore}
 * sẽ dàn phẳng ra cột khi lưu.</p>
 *
 * <p>Ghi khi oracle chốt (controller enforce). {@code outcome} là chuỗi tự do
 * (vd "confirmed") — chưa ép enum ở bản này vì tập giá trị chưa chốt.</p>
 */
public final class FindingRecord {

    private final String sigHash;
    private final Finding finding;
    private final String outcome;
    private final long recordedAtEpochMs;
    private final int hits; // số lần mục tiêu này được chốt/gặp lại (design: cột Hits)

    private FindingRecord(String sigHash, Finding finding, String outcome, long recordedAtEpochMs,
            int hits) {
        this.sigHash = requireNonBlank(sigHash, "sigHash");
        this.finding = Objects.requireNonNull(finding, "finding");
        this.outcome = requireNonBlank(outcome, "outcome");
        this.recordedAtEpochMs = recordedAtEpochMs;
        this.hits = Math.max(1, hits);
    }

    public static FindingRecord of(String sigHash, Finding finding, String outcome) {
        return new FindingRecord(sigHash, finding, outcome, System.currentTimeMillis(), 1);
    }

    public static FindingRecord of(String sigHash, Finding finding, String outcome,
            long recordedAtEpochMs) {
        return new FindingRecord(sigHash, finding, outcome, recordedAtEpochMs, 1);
    }

    public static FindingRecord of(String sigHash, Finding finding, String outcome,
            long recordedAtEpochMs, int hits) {
        return new FindingRecord(sigHash, finding, outcome, recordedAtEpochMs, hits);
    }

    public String sigHash() {
        return sigHash;
    }

    public Finding finding() {
        return finding;
    }

    public String outcome() {
        return outcome;
    }

    public long recordedAtEpochMs() {
        return recordedAtEpochMs;
    }

    public int hits() {
        return hits;
    }

    private static String requireNonBlank(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(name + " must be non-empty");
        }
        return value;
    }
}
