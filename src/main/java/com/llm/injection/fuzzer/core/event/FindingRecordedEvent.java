package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

import com.llm.injection.fuzzer.model.Finding;

/** Sự kiện: controller đã record một finding (oracle chốt). UI cập nhật bảng kết quả. */
public final class FindingRecordedEvent implements TaskEvent {

    private final String taskId;
    private final Finding finding;

    public FindingRecordedEvent(String taskId, Finding finding) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.finding = Objects.requireNonNull(finding, "finding");
    }

    @Override
    public String taskId() {
        return taskId;
    }

    public Finding finding() {
        return finding;
    }
}
