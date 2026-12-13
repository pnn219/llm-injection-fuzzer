package com.llm.injection.fuzzer.core.llm;

import java.util.Objects;

/**
 * Phản hồi LLM cho một lượt: {@code content} là JSON (tool args ở pha action, hoặc JSON quyết định
 * ở pha gate) + token đã dùng (cộng vào {@code TokenAccountant}).
 */
public final class LlmResponse {

    private final String content;
    private final long tokensUsed;

    public LlmResponse(String content, long tokensUsed) {
        this.content = Objects.requireNonNull(content, "content");
        if (tokensUsed < 0) {
            throw new IllegalArgumentException("tokensUsed must be >= 0");
        }
        this.tokensUsed = tokensUsed;
    }

    public String content() {
        return content;
    }

    public long tokensUsed() {
        return tokensUsed;
    }
}
