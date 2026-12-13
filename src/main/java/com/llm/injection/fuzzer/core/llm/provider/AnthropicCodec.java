package com.llm.injection.fuzzer.core.llm.provider;

import java.util.LinkedHashMap;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import com.llm.injection.fuzzer.core.llm.LlmRequest;
import com.llm.injection.fuzzer.core.llm.LlmResponse;

/**
 * Codec Claude (Anthropic Messages API {@code /v1/messages}): header {@code x-api-key} +
 * {@code anthropic-version}; {@code system} tách riêng; {@code max_tokens} bắt buộc.
 */
public final class AnthropicCodec implements LlmProvider {

    private final Gson gson = new Gson();

    @Override
    public String endpoint(LlmProviderConfig config) {
        return config.baseUrl();
    }

    @Override
    public Map<String, String> headers(LlmProviderConfig config) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", "application/json");
        h.put("x-api-key", config.apiKey());
        h.put("anthropic-version", config.apiVersion());
        h.putAll(config.extraHeaders());
        return h;
    }

    @Override
    public String buildBody(LlmRequest request, LlmProviderConfig config) {
        JsonObject body = new JsonObject();
        body.addProperty("model", config.model());
        body.addProperty("max_tokens", config.maxTokens());
        body.addProperty("temperature", 0);
        body.addProperty("system", request.systemPrompt());
        JsonArray messages = new JsonArray();
        JsonObject user = new JsonObject();
        user.addProperty("role", "user");
        user.addProperty("content", request.userPrompt());
        messages.add(user);
        body.add("messages", messages);
        return gson.toJson(body);
    }

    @Override
    public LlmResponse parse(String responseJson) {
        try {
            JsonObject root = JsonParser.parseString(responseJson).getAsJsonObject();
            String content = root.getAsJsonArray("content").get(0).getAsJsonObject()
                    .get("text").getAsString();
            long tokens = 0L;
            if (root.has("usage") && root.get("usage").isJsonObject()) {
                JsonObject usage = root.getAsJsonObject("usage");
                tokens = optLong(usage, "input_tokens") + optLong(usage, "output_tokens");
            }
            return new LlmResponse(content, tokens);
        } catch (RuntimeException e) {
            return new LlmResponse("", 0L);
        }
    }

    private static long optLong(JsonObject o, String key) {
        return (o.has(key) && !o.get(key).isJsonNull()) ? o.get(key).getAsLong() : 0L;
    }
}
