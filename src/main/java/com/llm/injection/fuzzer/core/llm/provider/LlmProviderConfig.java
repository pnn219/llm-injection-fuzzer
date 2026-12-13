package com.llm.injection.fuzzer.core.llm.provider;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Cấu hình một provider LLM (doc: ExtensionConfig provider/model + SecretStore API key).
 *
 * <p>Bất biến. {@code baseUrl} là endpoint đầy đủ người dùng cấu hình (phủ OpenAI/Azure/bên-thứ-3/
 * local). {@code apiKeyHeader}/{@code apiKeyPrefix} cho OpenAI-compatible (OpenAI: Authorization/Bearer;
 * Azure: api-key/""). {@code apiVersion} cho Anthropic. Gemini đặt key ở query (codec tự lo).</p>
 */
public final class LlmProviderConfig {

    private final String baseUrl;
    private final String model;
    private final String apiKey;
    private final long maxTokens;
    private final String apiKeyHeader;
    private final String apiKeyPrefix;
    private final String apiVersion;
    private final Map<String, String> extraHeaders;

    private LlmProviderConfig(Builder b) {
        this.baseUrl = requireNonBlank(b.baseUrl, "baseUrl");
        this.model = b.model == null ? "" : b.model;
        this.apiKey = b.apiKey == null ? "" : b.apiKey;
        this.maxTokens = b.maxTokens;
        this.apiKeyHeader = b.apiKeyHeader;
        this.apiKeyPrefix = b.apiKeyPrefix;
        this.apiVersion = b.apiVersion;
        this.extraHeaders = Map.copyOf(b.extraHeaders);
    }

    public static Builder builder(String baseUrl) {
        return new Builder(baseUrl);
    }

    public String baseUrl() {
        return baseUrl;
    }

    public String model() {
        return model;
    }

    public String apiKey() {
        return apiKey;
    }

    public long maxTokens() {
        return maxTokens;
    }

    public String apiKeyHeader() {
        return apiKeyHeader;
    }

    public String apiKeyPrefix() {
        return apiKeyPrefix;
    }

    public String apiVersion() {
        return apiVersion;
    }

    /** Header tùy chọn do người dùng thêm (vd OpenRouter {@code HTTP-Referer}/{@code X-Title}). Bất biến. */
    public Map<String, String> extraHeaders() {
        return extraHeaders;
    }

    private static String requireNonBlank(String v, String f) {
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalArgumentException(f + " must be non-empty");
        }
        return v;
    }

    public static final class Builder {
        private final String baseUrl;
        private String model = "";
        private String apiKey = "";
        private long maxTokens = 1024;
        private String apiKeyHeader = "Authorization";
        private String apiKeyPrefix = "Bearer ";
        private String apiVersion = "2023-06-01";
        private final Map<String, String> extraHeaders = new LinkedHashMap<>();

        private Builder(String baseUrl) {
            this.baseUrl = baseUrl;
        }

        public Builder model(String m) {
            this.model = m;
            return this;
        }

        public Builder apiKey(String k) {
            this.apiKey = k;
            return this;
        }

        public Builder maxTokens(long n) {
            this.maxTokens = n;
            return this;
        }

        public Builder apiKeyHeader(String h) {
            this.apiKeyHeader = h;
            return this;
        }

        public Builder apiKeyPrefix(String p) {
            this.apiKeyPrefix = p;
            return this;
        }

        public Builder apiVersion(String v) {
            this.apiVersion = v;
            return this;
        }

        /** Thêm một header tùy chọn (bỏ qua nếu tên/giá trị rỗng). */
        public Builder extraHeader(String name, String value) {
            if (name != null && !name.trim().isEmpty() && value != null) {
                this.extraHeaders.put(name.trim(), value);
            }
            return this;
        }

        public Builder extraHeaders(Map<String, String> headers) {
            if (headers != null) {
                headers.forEach(this::extraHeader);
            }
            return this;
        }

        public LlmProviderConfig build() {
            return new LlmProviderConfig(this);
        }
    }
}
