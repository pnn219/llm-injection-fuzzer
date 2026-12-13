package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/** Sự kiện cập nhật token tích lũy của task (nguồn: TokenAccountant). */
public final class TokenUsageEvent implements TaskEvent {

    private final String taskId;
    private final long totalTokens;

    public TokenUsageEvent(String taskId, long totalTokens) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        if (totalTokens < 0) {
            throw new IllegalArgumentException("totalTokens must be >= 0");
        }
        this.totalTokens = totalTokens;
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public long totalTokens() {
        return totalTokens;
    }
}
