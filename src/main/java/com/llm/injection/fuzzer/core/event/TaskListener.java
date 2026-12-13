package com.llm.injection.fuzzer.core.event;

/**
 * Bên lắng nghe sự kiện task (UI, ablation harness). Callback đồng bộ do {@link TaskEventBus} gọi.
 */
@FunctionalInterface
public interface TaskListener {

    void onEvent(TaskEvent event);
}
