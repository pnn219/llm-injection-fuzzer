package com.llm.injection.fuzzer.core.llm;

import java.util.List;
import java.util.Objects;

/**
 * Yêu cầu gửi tới LLM cho một lượt suy luận của một pha.
 *
 * <p>Bất biến. {@code tools} rỗng ở pha decision-gate (chỉ cần JSON), có 1 schema ở pha action
 * (function-calling). {@code systemPrompt} + {@code userPrompt} do {@link PromptBuilder} ghép.</p>
 */
public final class LlmRequest {

    private final String systemPrompt;
    private final String userPrompt;
    private final List<FunctionSchema> tools;

    public LlmRequest(String systemPrompt, String userPrompt, List<FunctionSchema> tools) {
        this.systemPrompt = Objects.requireNonNull(systemPrompt, "systemPrompt");
        this.userPrompt = Objects.requireNonNull(userPrompt, "userPrompt");
        this.tools = List.copyOf(tools);
    }

    public String systemPrompt() {
        return systemPrompt;
    }

    public String userPrompt() {
        return userPrompt;
    }

    public List<FunctionSchema> tools() {
        return tools;
    }
}
