package com.llm.injection.fuzzer.core.task;

import java.util.List;

import com.llm.injection.fuzzer.model.Finding;

/** Kết quả một task: finding đã chốt + tổng hợp + lý do dừng. */
public final class TaskOutcome {

    private final List<Finding> findings;
    private final String summary;
    private final String stopReason;

    public TaskOutcome(List<Finding> findings, String summary, String stopReason) {
        this.findings = List.copyOf(findings);
        this.summary = summary == null ? "" : summary;
        this.stopReason = stopReason == null ? "" : stopReason;
    }

    public List<Finding> findings() {
        return findings;
    }

    public String summary() {
        return summary;
    }

    public String stopReason() {
        return stopReason;
    }
}
