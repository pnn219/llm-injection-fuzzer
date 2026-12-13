package com.llm.injection.fuzzer.core.event;

import java.util.Objects;

/**
 * Sự kiện: agent bắt đầu một bước (một lần thực thi một pha trong 8 pha lõi). Dùng để vẽ rail
 * "Task progress" sinh dần — mỗi bước một dòng theo đúng diễn biến (có lặp), mang {@code title}
 * ngắn do AI đặt (pha Auto dùng tên mặc định). Khác {@link PhaseChangedEvent} (dòng trace/nội dung):
 * StepEvent chỉ đánh dấu ranh giới bước cho rail.
 *
 * <p>{@code phase} luôn là một trong 8 pha lõi (RECON/SELECT/PROBE/INTERPRET/ADAPT/CONFIRM/DECIDE/
 * REPORT) — controller sở hữu vòng lặp nên bước không bao giờ ra ngoài khung.</p>
 */
public final class StepEvent implements TaskEvent {

    private final String taskId;
    private final String phase;
    private final String title;

    public StepEvent(String taskId, String phase, String title) {
        this.taskId = Objects.requireNonNull(taskId, "taskId");
        this.phase = Objects.requireNonNull(phase, "phase");
        this.title = title == null ? "" : title.trim();
    }

    @Override
    public String taskId() {
        return taskId;
    }

    /** Pha lõi của bước (RECON/SELECT/.../REPORT). */
    public String phase() {
        return phase;
    }

    /** Tên ngắn do AI đặt (hoặc mặc định cho pha Auto); có thể rỗng. */
    public String title() {
        return title;
    }
}
