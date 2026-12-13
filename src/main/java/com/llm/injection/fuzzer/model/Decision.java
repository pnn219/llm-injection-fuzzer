package com.llm.injection.fuzzer.model;

import java.util.Objects;

/**
 * Quyết định điều phối của LLM ở pha suy luận — continue / pivot / stop (không có tool).
 *
 * <p>Bất biến. {@code confidence} (0..1) <b>chỉ để sắp ưu tiên</b>, không dùng kết luận.
 * {@code pivotParam} chỉ có nghĩa khi {@link Kind#PIVOT}.</p>
 */
public final class Decision {

    public enum Kind {
        CONTINUE,
        PIVOT,
        STOP
    }

    private final Kind kind;
    private final String note;
    private final double confidence;
    private final String pivotParam;

    private Decision(Kind kind, String note, double confidence, String pivotParam) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.note = note == null ? "" : note;
        if (confidence < 0.0 || confidence > 1.0) {
            throw new IllegalArgumentException("confidence must be in [0,1]");
        }
        this.confidence = confidence;
        this.pivotParam = pivotParam;
    }

    public static Decision cont(String note, double confidence) {
        return new Decision(Kind.CONTINUE, note, confidence, null);
    }

    public static Decision pivot(String pivotParam, String note, double confidence) {
        if (pivotParam == null || pivotParam.trim().isEmpty()) {
            throw new IllegalArgumentException("pivotParam must be non-empty for PIVOT");
        }
        return new Decision(Kind.PIVOT, note, confidence, pivotParam);
    }

    public static Decision stop(String note, double confidence) {
        return new Decision(Kind.STOP, note, confidence, null);
    }

    public Kind kind() {
        return kind;
    }

    public String note() {
        return note;
    }

    public double confidence() {
        return confidence;
    }

    /** Param để pivot sang; null khi không phải {@link Kind#PIVOT}. */
    public String pivotParam() {
        return pivotParam;
    }
}
