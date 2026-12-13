package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

import com.llm.injection.fuzzer.model.Attempt;

/** Sự kiện: agent vừa gửi một request (một {@link Attempt}). UI đổ vào Results table + Logger. */
public final class AttemptRecordedEvent implements TaskEvent {

    private final String taskId;
    private final Attempt attempt;

    public AttemptRecordedEvent(String taskId, Attempt attempt) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.attempt = Objects.requireNonNull(attempt, "attempt");
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public Attempt attempt() {
        return attempt;
    }
}
