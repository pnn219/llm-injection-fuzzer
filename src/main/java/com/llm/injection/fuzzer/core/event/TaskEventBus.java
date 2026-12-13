package com.llm.injection.fuzzer.core.event;

import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Bus phát sự kiện task — controller phát, nhiều listener nghe. Tách UI khỏi lõi:
 * lõi chỉ phát {@link TaskEvent}; UI/harness đăng ký {@link TaskListener}.
 *
 * <p>Danh sách listener an toàn luồng ({@link CopyOnWriteArrayList}). Một listener ném lỗi không làm
 * hỏng việc phát tới listener khác, cũng không làm gãy vòng điều khiển — lỗi listener được nuốt.</p>
 */
public final class TaskEventBus {

    private final CopyOnWriteArrayList<TaskListener> listeners = new CopyOnWriteArrayList<>();

    public void register(TaskListener listener) {
        listeners.addIfAbsent(Objects.requireNonNull(listener, "listener"));
    }

    public void unregister(TaskListener listener) {
        listeners.remove(listener);
    }

    public int listenerCount() {
        return listeners.size();
    }

    /** Phát sự kiện tới mọi listener; cô lập lỗi từng listener. */
    public void publish(TaskEvent event) {
        Objects.requireNonNull(event, "event");
        for (TaskListener listener : listeners) {
            try {
                listener.onEvent(event);
            } catch (RuntimeException ignored) {
                // Listener lỗi không được làm gãy lõi/phát tới listener khác.
            }
        }
    }
}
