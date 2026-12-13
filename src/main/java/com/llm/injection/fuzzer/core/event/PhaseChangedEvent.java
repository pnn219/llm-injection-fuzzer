package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/**
 * Sự kiện: task chuyển sang một pha mới (nguồn: TaskController). UI vẽ phase strip + dòng trace
 * "Task summary" (prototype). Mang {@code phase} dạng chuỗi + chỉ số/tổng để không phụ thuộc
 * {@code core/controller} (giữ {@code core/event} chỉ phụ thuộc {@code model/}).
 */
public final class PhaseChangedEvent implements TaskEvent {

    private final String taskId;
    private final String phase;
    private final int index;
    private final int count;
    private final String note;

    public PhaseChangedEvent(String taskId, String phase, int index, int count, String note) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.phase = Objects.requireNonNull(phase, "phase");
        this.index = index;
        this.count = count;
        this.note = note == null ? "" : note;
    }

    @Override
    public String taskId() {
        return taskId;
    }

    /** Tên pha (RECON/SELECT/.../REPORT). */
    public String phase() {
        return phase;
    }

    /** Chỉ số pha 0-based trong chuỗi 8 pha (để tô sáng strip). */
    public int index() {
        return index;
    }

    public int count() {
        return count;
    }

    /** Ghi chú ngắn cho dòng trace (actor/kết quả). */
    public String note() {
        return note;
    }
}
