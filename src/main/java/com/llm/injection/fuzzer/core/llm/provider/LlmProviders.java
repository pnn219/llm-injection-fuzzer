package com.llm.injection.fuzzer.core.llm.provider;

import java.util.Locale;

/** Chọn codec theo tên provider. */
public final class LlmProviders {

    private LlmProviders() {
    }

    /** openai|azure → OpenAiCodec; anthropic|claude → AnthropicCodec; gemini|google → GeminiCodec. */
    public static LlmProvider codec(String type) {
        String t = type == null ? "" : type.toLowerCase(Locale.ROOT);
        switch (t) {
            case "anthropic":
            case "claude":
                return new AnthropicCodec();
            case "gemini":
            case "google":
                return new GeminiCodec();
            default:
                return new OpenAiCodec();
        }
    }
}
