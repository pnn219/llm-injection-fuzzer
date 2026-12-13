package com.llm.injection.fuzzer.core.llm.provider;

import java.util.Map;

import com.llm.injection.fuzzer.core.llm.LlmRequest;
import com.llm.injection.fuzzer.core.llm.LlmResponse;

/**
 * Codec provider-specific cho {@link GenericRestLlmClient}: gói {@link LlmRequest} thành body/headers/
 * endpoint của một hãng và parse response về {@link LlmResponse}. Thuần, không I/O (transport lo gửi).
 */
public interface LlmProvider {

    String endpoint(LlmProviderConfig config);

    Map<String, String> headers(LlmProviderConfig config);

    String buildBody(LlmRequest request, LlmProviderConfig config);

    LlmResponse parse(String responseJson);
}
