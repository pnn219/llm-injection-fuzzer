package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/** Sự kiện: agent (Interactive mode) đang chờ duyệt một payload. UI hiện banner Approve/Edit/Skip. */
public final class ApprovalRequestedEvent implements TaskEvent {

    private final String taskId;
    private final String phase;
    private final String param;
    private final String payload;

    public ApprovalRequestedEvent(String taskId, String phase, String param, String payload) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.phase = phase == null ? "" : phase;
        this.param = param == null ? "" : param;
        this.payload = payload == null ? "" : payload;
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public String phase() {
        return phase;
    }

    public String param() {
        return param;
    }

    public String payload() {
        return payload;
    }
}
