package com.llm.injection.fuzzer.core.task;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.BiConsumer;
import java.util.function.Supplier;

import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.core.event.TaskStateChangedEvent;
import com.llm.injection.fuzzer.model.Task;
import com.llm.injection.fuzzer.model.TaskState;

/**
 * Chạy task trên luồng nền: {@link ExecutorService} +
 * cancel. Cập nhật {@link TaskState} + <b>phát {@link TaskStateChangedEvent}</b> để UI refresh, và
 * báo lỗi qua {@code onError} (không nuốt lỗi âm thầm).
 */
public final class TaskRunner implements AutoCloseable {

    private final ExecutorService executor;
    private final ConcurrentHashMap<String, Future<?>> running = new ConcurrentHashMap<>();
    private final TaskEventBus events;                 // nullable
    private final BiConsumer<Task, Throwable> onError; // nullable (log)

    public TaskRunner() {
        this(null, null);
    }

    public TaskRunner(TaskEventBus events, BiConsumer<Task, Throwable> onError) {
        this.events = events;
        this.onError = onError;
        this.executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "llmfuzz-task");
            t.setDaemon(true);
            return t;
        });
    }

    /** Nộp {@code work} (thường là {@code () -> taskController.run()}) chạy nền cho {@code task}. */
    public Future<?> submit(Task task, Supplier<TaskOutcome> work) {
        Objects.requireNonNull(task, "task");
        Objects.requireNonNull(work, "work");
        task.setState(TaskState.RUNNING);
        emit(task, "started");
        Future<?> future = executor.submit(() -> {
            try {
                TaskOutcome outcome = work.get();
                task.setResult(outcome.summary(), outcome.findings());
                boolean errored = "error".equals(outcome.stopReason());
                task.setState(errored ? TaskState.FAILED : TaskState.COMPLETED);
                emit(task, errored ? outcome.summary() : outcome.stopReason());
                if (errored) {
                    // Controller đã bắt lỗi nội bộ (giữ partial findings) → vẫn log full ra Burp Errors.
                    notifyError(task, new RuntimeException(outcome.summary()));
                }
            } catch (RuntimeException e) {
                task.setResult("Failed: " + e.getMessage(), java.util.List.of());
                task.setState(TaskState.FAILED);
                emit(task, "error: " + e.getMessage());
                notifyError(task, e);
            } finally {
                running.remove(task.id());
            }
        });
        running.put(task.id(), future);
        return future;
    }

    /**
     * Báo lỗi ra {@code onError} an toàn: handler thường gọi {@code Logging.logToError} của Burp, vốn có thể
     * ném (NPE do logging null lúc unload/đa luồng). Nuốt lỗi handler để không phá bookkeeping task (trước đây
     * nó văng ra runnable, và còn kích hoạt lại chính nó trong khối catch → lỗi kép).
     */
    private void notifyError(Task task, Throwable err) {
        if (onError == null) {
            return;
        }
        try {
            onError.accept(task, err);
        } catch (RuntimeException ignored) {
            // handler log hỏng → bỏ qua; task vẫn kết thúc sạch
        }
    }

    private void emit(Task task, String note) {
        if (events != null) {
            try {
                events.publish(new TaskStateChangedEvent(task.id(), task.state().name(), note));
            } catch (RuntimeException ignored) {
                // phát event là best-effort
            }
        }
    }

    /** Hủy task đang chạy (ngắt luồng); đặt {@link TaskState#STOPPED}. */
    public void cancel(String taskId) {
        Future<?> future = running.remove(taskId);
        if (future != null) {
            future.cancel(true);
        }
    }

    public boolean isRunning(String taskId) {
        return running.containsKey(taskId);
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }
}
