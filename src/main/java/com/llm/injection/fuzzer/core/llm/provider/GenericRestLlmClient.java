package com.llm.injection.fuzzer.core.llm.provider;

import java.io.IOException;
import java.util.Objects;

import com.llm.injection.fuzzer.core.llm.LlmClient;
import com.llm.injection.fuzzer.core.llm.LlmRequest;
import com.llm.injection.fuzzer.core.llm.LlmResponse;

/**
 * {@link LlmClient} REST đa nguồn.
 *
 * <p>Transport (HTTP) tách khỏi codec (provider): đổi provider = đổi {@link LlmProvider} + config,
 * không đụng logic agent. Lỗi mạng/HTTP → {@link LlmException} (unchecked) để controller xử lý.</p>
 */
public final class GenericRestLlmClient implements LlmClient {

    private final LlmProvider provider;
    private final LlmProviderConfig config;
    private final HttpTransport transport;
    private final java.util.function.Consumer<String> rawSink; // nullable — nhận raw response để chẩn đoán

    public GenericRestLlmClient(LlmProvider provider, LlmProviderConfig config, HttpTransport transport,
            java.util.function.Consumer<String> rawSink) {
        this.provider = Objects.requireNonNull(provider, "provider");
        this.config = Objects.requireNonNull(config, "config");
        this.transport = Objects.requireNonNull(transport, "transport");
        this.rawSink = rawSink;
    }

    public GenericRestLlmClient(LlmProvider provider, LlmProviderConfig config, HttpTransport transport) {
        this(provider, config, transport, null);
    }

    /** Dùng transport thật (java.net.http). */
    public GenericRestLlmClient(LlmProvider provider, LlmProviderConfig config) {
        this(provider, config, new JdkHttpTransport(), null);
    }

    /** Dùng transport thật + sink log raw response (chẩn đoán parse rỗng). */
    public GenericRestLlmClient(LlmProvider provider, LlmProviderConfig config,
            java.util.function.Consumer<String> rawSink) {
        this(provider, config, new JdkHttpTransport(), rawSink);
    }

    @Override
    public LlmResponse complete(LlmRequest request) {
        String endpoint = provider.endpoint(config);
        try {
            String body = provider.buildBody(request, config);
            String response = transport.post(endpoint, provider.headers(config), body);
            LlmResponse parsed = provider.parse(response);
            // Parse ra rỗng dù HTTP 200 → gần như chắc là lệch schema. Lộ raw (cắt gọn) để sửa parse().
            if (rawSink != null && (parsed.content() == null || parsed.content().isBlank())) {
                rawSink.accept("parsed EMPTY - raw response: " + truncate(response, 1200));
            }
            return parsed;
        } catch (IOException e) {
            throw new LlmException("LLM call failed", e);
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "(null)";
        }
        String oneLine = s.replaceAll("\\s+", " ").trim();
        return oneLine.length() > max ? oneLine.substring(0, max) + "...(" + s.length() + " chars)" : oneLine;
    }

    /** Lỗi gọi LLM (unchecked). */
    public static final class LlmException extends RuntimeException {
        public LlmException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
