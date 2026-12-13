package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/** Sự kiện đổi trạng thái task (RUNNING→COMPLETED/FAILED/STOPPED). UI refresh danh sách + card. */
public final class TaskStateChangedEvent implements TaskEvent {

    private final String taskId;
    private final String state;
    private final String note;

    public TaskStateChangedEvent(String taskId, String state, String note) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.state = Objects.requireNonNull(state, "state");
        this.note = note == null ? "" : note;
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public String state() {
        return state;
    }

    public String note() {
        return note;
    }
}
