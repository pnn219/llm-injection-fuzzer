package com.llm.injection.fuzzer.core.llm.provider;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/**
 * Transport HTTP thật bằng {@link java.net.http.HttpClient} (JDK, không thêm dependency).
 *
 * <p>Đây là cửa mạng tới <b>LLM API bên thứ 3</b> — khác cửa tới target (chỉ
 * {@code BurpHttpExecutor} mới gửi HTTP tới target). Dữ liệu gửi LLM chưa qua redaction nào —
 * hạn chế đã biết, chưa làm ở bản lab này.</p>
 */
public final class JdkHttpTransport implements HttpTransport {

    private final HttpClient client;
    private final Duration timeout;

    public JdkHttpTransport() {
        this(Duration.ofSeconds(120)); // nhiều task chạy song song → LLM (9router→Claude) chậm dưới tải; 60s hay timeout
    }

    public JdkHttpTransport(Duration timeout) {
        this.timeout = timeout;
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();
    }

    @Override
    public String post(String url, Map<String, String> headers, String body) throws IOException {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(timeout)
                .POST(HttpRequest.BodyPublishers.ofString(body, java.nio.charset.StandardCharsets.UTF_8));
        headers.forEach(builder::header);
        try {
            HttpResponse<String> resp = client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() / 100 != 2) {
                throw new IOException("LLM HTTP " + resp.statusCode() + ": " + truncate(resp.body()));
            }
            return resp.body();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("LLM request interrupted", e);
        }
    }

    private static String truncate(String s) {
        if (s == null) {
            return "";
        }
        return s.length() > 500 ? s.substring(0, 500) : s;
    }
}
