package com.llm.injection.fuzzer.core.task;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Registry {@link TaskControl} theo taskId — chia sẻ giữa nơi tạo task (launcher → controller) và UI
 * (nút Pause/Resume/Finish). Bền luồng.
 */
public final class TaskControls {

    private final ConcurrentHashMap<String, TaskControl> map = new ConcurrentHashMap<>();

    public TaskControl create(String taskId) {
        TaskControl c = new TaskControl();
        map.put(taskId, c);
        return c;
    }

    public TaskControl get(String taskId) {
        return map.get(taskId);
    }

    public void pause(String taskId) {
        TaskControl c = map.get(taskId);
        if (c != null) {
            c.pause();
        }
    }

    public void resume(String taskId) {
        TaskControl c = map.get(taskId);
        if (c != null) {
            c.resume();
        }
    }

    public void stop(String taskId) {
        TaskControl c = map.get(taskId);
        if (c != null) {
            c.stop();
        }
    }

    public void remove(String taskId) {
        map.remove(taskId);
    }
}
