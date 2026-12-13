package com.llm.injection.fuzzer.core.llm;

/**
 * Kết quả một lượt {@link PhaseReasoner}: hoặc một {@link ToolCall} (pha action), hoặc JSON quyết
 * định (pha gate), hoặc FAILED (JSON hỏng sau N re-prompt → controller fallback theo mode).
 */
public final class ReasonerResult {

    public enum Kind {
        TOOL_CALL,
        JSON,
        FAILED
    }

    private final Kind kind;
    private final ToolCall toolCall;
    private final String json;
    private final String failReason;
    private final long tokensUsed;

    private ReasonerResult(Kind kind, ToolCall toolCall, String json, String failReason, long tokensUsed) {
        this.kind = kind;
        this.toolCall = toolCall;
        this.json = json;
        this.failReason = failReason;
        this.tokensUsed = tokensUsed;
    }

    public static ReasonerResult toolCall(ToolCall toolCall, long tokensUsed) {
        return new ReasonerResult(Kind.TOOL_CALL, toolCall, null, null, tokensUsed);
    }

    public static ReasonerResult json(String json, long tokensUsed) {
        return new ReasonerResult(Kind.JSON, null, json, null, tokensUsed);
    }

    public static ReasonerResult failed(String failReason, long tokensUsed) {
        return new ReasonerResult(Kind.FAILED, null, null, failReason, tokensUsed);
    }

    public Kind kind() {
        return kind;
    }

    /** null trừ khi {@link Kind#TOOL_CALL}. */
    public ToolCall toolCall() {
        return toolCall;
    }

    /** null trừ khi {@link Kind#JSON}. */
    public String json() {
        return json;
    }

    /** null trừ khi {@link Kind#FAILED}. */
    public String failReason() {
        return failReason;
    }

    public long tokensUsed() {
        return tokensUsed;
    }
}
