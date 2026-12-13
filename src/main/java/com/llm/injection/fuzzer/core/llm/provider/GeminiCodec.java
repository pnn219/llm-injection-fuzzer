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
 * Codec Google Gemini ({@code generateContent}): API key ở query {@code ?key=};
 * {@code systemInstruction} + {@code contents}; ép JSON qua {@code responseMimeType}.
 */
public final class GeminiCodec implements LlmProvider {

    private final Gson gson = new Gson();

    @Override
    public String endpoint(LlmProviderConfig config) {
        String sep = config.baseUrl().contains("?") ? "&" : "?";
        return config.baseUrl() + sep + "key=" + config.apiKey();
    }

    @Override
    public Map<String, String> headers(LlmProviderConfig config) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", "application/json");
        h.putAll(config.extraHeaders());
        return h;
    }

    @Override
    public String buildBody(LlmRequest request, LlmProviderConfig config) {
        JsonObject body = new JsonObject();
        body.add("systemInstruction", parts(request.systemPrompt(), null));
        JsonArray contents = new JsonArray();
        contents.add(parts(request.userPrompt(), "user"));
        body.add("contents", contents);
        JsonObject genCfg = new JsonObject();
        genCfg.addProperty("responseMimeType", "application/json");
        genCfg.addProperty("temperature", 0);
        genCfg.addProperty("maxOutputTokens", config.maxTokens());
        body.add("generationConfig", genCfg);
        return gson.toJson(body);
    }

    @Override
    public LlmResponse parse(String responseJson) {
        try {
            JsonObject root = JsonParser.parseString(responseJson).getAsJsonObject();
            String content = root.getAsJsonArray("candidates").get(0).getAsJsonObject()
                    .getAsJsonObject("content").getAsJsonArray("parts").get(0).getAsJsonObject()
                    .get("text").getAsString();
            long tokens = 0L;
            if (root.has("usageMetadata") && root.get("usageMetadata").isJsonObject()) {
                JsonObject um = root.getAsJsonObject("usageMetadata");
                if (um.has("totalTokenCount")) {
                    tokens = um.get("totalTokenCount").getAsLong();
                }
            }
            return new LlmResponse(content, tokens);
        } catch (RuntimeException e) {
            return new LlmResponse("", 0L);
        }
    }

    /** {@code {parts:[{text:...}], role?}}. */
    private static JsonObject parts(String text, String role) {
        JsonObject o = new JsonObject();
        if (role != null) {
            o.addProperty("role", role);
        }
        JsonArray parts = new JsonArray();
        JsonObject part = new JsonObject();
        part.addProperty("text", text);
        parts.add(part);
        o.add("parts", parts);
        return o;
    }
}
