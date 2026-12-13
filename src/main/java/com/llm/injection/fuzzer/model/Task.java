package com.llm.injection.fuzzer.model;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Một task fuzz. Danh tính + mục tiêu bất biến; {@link TaskState} và
 * kết quả thay đổi theo vòng đời (an toàn luồng — TaskRunner cập nhật từ luồng nền).
 */
public final class Task {

    private final String id;
    private final String prompt;
    private final ParamTarget target;
    private final long createdAtEpochMs;

    private final AtomicReference<TaskState> state = new AtomicReference<>(TaskState.QUEUED);
    private volatile String summary = "";
    private volatile String source = "";
    private volatile List<Finding> findings = List.of();

    public Task(String id, String prompt, ParamTarget target) {
        this.id = requireNonBlank(id, "id");
        this.prompt = prompt == null ? "" : prompt;
        this.target = Objects.requireNonNull(target, "target");
        this.createdAtEpochMs = System.currentTimeMillis();
    }

    /** Nguồn tạo task (Proxy/Repeater/Pasted…) để hiển thị. */
    public String source() {
        return source;
    }

    public void setSource(String s) {
        this.source = s == null ? "" : s;
    }

    public String id() {
        return id;
    }

    public String prompt() {
        return prompt;
    }

    public ParamTarget target() {
        return target;
    }

    public long createdAtEpochMs() {
        return createdAtEpochMs;
    }

    public TaskState state() {
        return state.get();
    }

    public void setState(TaskState next) {
        state.set(Objects.requireNonNull(next, "next"));
    }

    public String summary() {
        return summary;
    }

    public List<Finding> findings() {
        return findings;
    }

    /** Gán kết quả khi task hoàn tất. */
    public void setResult(String summary, List<Finding> findings) {
        this.summary = summary == null ? "" : summary;
        this.findings = findings == null ? List.of() : List.copyOf(findings);
    }

    private static String requireNonBlank(String v, String f) {
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException(f + " must be non-empty");
        }
        return v;
    }
}
