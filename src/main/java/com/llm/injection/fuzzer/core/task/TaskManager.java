package com.llm.injection.fuzzer.core.task;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.model.Task;

/**
 * Tạo/lưu/hủy nhiều task và cấp danh sách cho UI.
 * An toàn luồng ({@link ConcurrentHashMap}). Vòng chạy một task do {@code TaskController}; chạy nền
 * do {@code TaskRunner}.
 */
public final class TaskManager {

    private final ConcurrentHashMap<String, Task> tasks = new ConcurrentHashMap<>();
    private final AtomicLong seq = new AtomicLong();

    public Task create(String prompt, ParamTarget target) {
        String id = "t-" + seq.incrementAndGet();
        Task task = new Task(id, prompt, target);
        tasks.put(id, task);
        return task;
    }

    public Optional<Task> get(String id) {
        return Optional.ofNullable(tasks.get(id));
    }

    /** Danh sách task theo thứ tự tạo (id tăng dần). */
    public List<Task> list() {
        List<Task> out = new ArrayList<>(tasks.values());
        out.sort((a, b) -> Long.compare(idNum(a), idNum(b)));
        return out;
    }

    public void remove(String id) {
        tasks.remove(id);
    }

    public int count() {
        return tasks.size();
    }

    private static long idNum(Task t) {
        try {
            return Long.parseLong(t.id().substring(2));
        } catch (RuntimeException e) {
            return Long.MAX_VALUE;
        }
    }
}
