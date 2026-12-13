package com.llm.injection.fuzzer.core.event;

/**
 * Sự kiện vòng đời task. Controller phát; UI & ablation harness lắng
 * nghe qua {@link TaskEventBus}. Đây là <b>cơ chế tách UI khỏi lõi</b> (ràng buộc:
 * {@code core/*} không import {@code ui/*}).
 *
 * <p>Interface đánh dấu; các sự kiện cụ thể (token, finding, đổi pha…) hiện thực nó. Sự kiện chỉ
 * phụ thuộc {@code model/} (không phụ thuộc {@code core/controller}) để tránh vòng phụ thuộc —
 * sự kiện mang {@code Phase} do bên phát (controller) định nghĩa và implement interface này.</p>
 */
public interface TaskEvent {

    /** Id task phát sinh sự kiện. */
    String taskId();
}
