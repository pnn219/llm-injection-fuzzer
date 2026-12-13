package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/** Sự kiện cập nhật bộ đếm task (request/token/thời gian) — cho counters "Req x/max · Time m:ss". */
public final class TaskProgressEvent implements TaskEvent {

    private final String taskId;
    private final int requests;
    private final long tokens;
    private final long elapsedMs;
    private final int requestsMax;
    private final long tokensMax;

    /** Không kèm trần (0 = không rõ) — UI tự fallback về config chung. */
    public TaskProgressEvent(String taskId, int requests, long tokens, long elapsedMs) {
        this(taskId, requests, tokens, elapsedMs, 0, 0L);
    }

    /** Kèm trần budget của chính task (per-task cfg) để UI hiển thị mẫu số đúng, không lấy config chung. */
    public TaskProgressEvent(String taskId, int requests, long tokens, long elapsedMs,
            int requestsMax, long tokensMax) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.requests = requests;
        this.tokens = tokens;
        this.elapsedMs = elapsedMs;
        this.requestsMax = requestsMax;
        this.tokensMax = tokensMax;
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public int requests() {
        return requests;
    }

    public long tokens() {
        return tokens;
    }

    public long elapsedMs() {
        return elapsedMs;
    }

    /** Trần request của task (0 = không rõ/không giới hạn). */
    public int requestsMax() {
        return requestsMax;
    }

    /** Trần token của task (0 = không rõ/không giới hạn). */
    public long tokensMax() {
        return tokensMax;
    }
}
