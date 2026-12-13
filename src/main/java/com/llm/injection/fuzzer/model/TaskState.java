package com.llm.injection.fuzzer.model;

/**
 * Trạng thái vòng đời task.
 */
public enum TaskState {
    QUEUED,
    RUNNING,
    PAUSED,
    STOPPED,
    COMPLETED,
    FAILED
}
