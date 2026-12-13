package com.llm.injection.fuzzer.core.llm.provider;

import java.io.IOException;
import java.util.Map;

/**
 * Lớp vận chuyển HTTP cho {@link GenericRestLlmClient} — tách để test headless (fake transport).
 * Impl thật: {@link JdkHttpTransport} (java.net.http).
 */
@FunctionalInterface
public interface HttpTransport {

    /** POST {@code body} tới {@code url} với {@code headers}; trả body phản hồi (chuỗi). */
    String post(String url, Map<String, String> headers, String body) throws IOException;
}
