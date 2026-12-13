package com.llm.injection.fuzzer.core.llm;

import java.util.Objects;

/**
 * Lời gọi tool do LLM phát ở pha action (PhaseReasoner trả ToolCall hoặc Decision).
 * {@code name} là 1 trong 3 tool ({@code fuzz_params}/{@code send_request}/{@code confirm});
 * {@code argsJson} là tham số dạng JSON (controller/tool executor parse khi chạy).
 */
public final class ToolCall {

    private final String name;
    private final String argsJson;

    public ToolCall(String name, String argsJson) {
        this.name = requireNonBlank(name, "name");
        this.argsJson = Objects.requireNonNull(argsJson, "argsJson");
    }

    public String name() {
        return name;
    }

    public String argsJson() {
        return argsJson;
    }

    private static String requireNonBlank(String v, String f) {
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException(f + " must be non-empty");
        }
        return v;
    }
}
