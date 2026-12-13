package com.llm.injection.fuzzer.core.llm.provider;

import java.util.Objects;

/**
 * Preset một nguồn LLM cho UI: tên hiển thị + {@code providerType} (chọn codec qua
 * {@link LlmProviders#codec}) + endpoint mặc định + model gợi ý + ghi chú. Bất biến, chỉ dữ liệu —
 * {@code core} không phụ thuộc {@code ui}.
 *
 * <p>OpenRouter và các nguồn bên-thứ-3/local (Groq/Together/DeepSeek/Ollama/Custom) đều
 * <b>OpenAI-compatible</b> ⇒ dùng {@link OpenAiCodec}; chỉ khác {@code baseUrl}/model/key.</p>
 */
public final class LlmProviderPreset {

    private final String displayName;
    private final String providerType;
    private final String baseUrl;
    private final String defaultModel;
    private final String hint;

    public LlmProviderPreset(String displayName, String providerType, String baseUrl,
            String defaultModel, String hint) {
        this.displayName = Objects.requireNonNull(displayName, "displayName");
        this.providerType = Objects.requireNonNull(providerType, "providerType");
        this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl");
        this.defaultModel = defaultModel == null ? "" : defaultModel;
        this.hint = hint == null ? "" : hint;
    }

    public String displayName() {
        return displayName;
    }

    /** Giá trị lưu vào {@code AgentSettings.providerType} (điều hướng codec + header đặc thù). */
    public String providerType() {
        return providerType;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public String defaultModel() {
        return defaultModel;
    }

    /** Gợi ý ngắn (hiển thị ở UI): chỗ lấy key, lưu ý endpoint. */
    public String hint() {
        return hint;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
