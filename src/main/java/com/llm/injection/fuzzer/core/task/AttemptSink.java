package com.llm.injection.fuzzer.core.task;

import java.util.concurrent.atomic.AtomicLong;

import com.llm.injection.fuzzer.core.event.AttemptRecordedEvent;
import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.model.Attempt;

/**
 * Thu các {@link Attempt} (request agent gửi) để UI hiển thị (Results table + Logger). Tool/controller
 * gọi {@link #record}; implementation phát {@link AttemptRecordedEvent}. Giữ bộ đếm seq tăng dần.
 */
public interface AttemptSink {

    /** Seq kế tiếp (ổn định trong một task). */
    long next();

    void record(Attempt attempt);

    /** Sink phát sự kiện qua {@link TaskEventBus}. */
    final class Emitting implements AttemptSink {
        private final String taskId;
        private final TaskEventBus events;
        private final AtomicLong seq = new AtomicLong();

        public Emitting(String taskId, TaskEventBus events) {
            this.taskId = taskId;
            this.events = events;
        }

        @Override
        public long next() {
            return seq.incrementAndGet();
        }

        @Override
        public void record(Attempt attempt) {
            if (events != null && attempt != null) {
                events.publish(new AttemptRecordedEvent(taskId, attempt));
            }
        }
    }
}
