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
 * Codec OpenAI chat-completions — dùng chung cho <b>OpenAI, Azure OpenAI, bên-thứ-3, local</b>
 * (chỉ đổi {@code baseUrl}/{@code apiKeyHeader}/{@code apiKeyPrefix} trong {@link LlmProviderConfig}).
 * Yêu cầu JSON ({@code response_format:json_object}).
 */
public final class OpenAiCodec implements LlmProvider {

    private final Gson gson = new Gson();

    @Override
    public String endpoint(LlmProviderConfig config) {
        return resolveEndpoint(config.baseUrl());
    }

    /**
     * Chuẩn hóa endpoint OpenAI-compatible: nếu người dùng chỉ nhập gốc ({@code .../v1} hoặc host) thì
     * tự thêm {@code /chat/completions}. Giữ nguyên nếu đã có {@code chat/completions} hoặc có query
     * (Azure {@code ?api-version=}).
     */
    static String resolveEndpoint(String baseUrl) {
        if (baseUrl == null) {
            return "";
        }
        String url = baseUrl.trim();
        if (url.isEmpty() || url.contains("?")) {
            return url; // Azure/endpoint đặc thù — để nguyên
        }
        String noSlash = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
        if (noSlash.endsWith("/chat/completions")) {
            return noSlash;
        }
        return noSlash + "/chat/completions";
    }

    @Override
    public Map<String, String> headers(LlmProviderConfig config) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", "application/json");
        h.put(config.apiKeyHeader(), config.apiKeyPrefix() + config.apiKey());
        h.putAll(config.extraHeaders()); // OpenRouter/bên-thứ-3: HTTP-Referer, X-Title, ...
        return h;
    }

    @Override
    public String buildBody(LlmRequest request, LlmProviderConfig config) {
        JsonObject body = new JsonObject();
        body.addProperty("model", config.model());
        JsonArray messages = new JsonArray();
        messages.add(message("system", request.systemPrompt()));
        messages.add(message("user", request.userPrompt()));
        body.add("messages", messages);
        body.addProperty("max_tokens", config.maxTokens());
        body.addProperty("temperature", 0);
        body.addProperty("stream", false); // xin non-streaming (9router/1 số proxy mặc định stream)
        JsonObject rf = new JsonObject();
        rf.addProperty("type", "json_object");
        body.add("response_format", rf);
        return gson.toJson(body);
    }

    @Override
    public LlmResponse parse(String responseJson) {
        try {
            String body = responseJson == null ? "" : responseJson.trim();
            // SSE streaming (9router/proxy): nhiều dòng "data: {chunk}" — nối delta.content lại.
            if (body.startsWith("data:") || body.contains("\ndata:") || body.contains("\"chat.completion.chunk\"")) {
                return parseSse(body);
            }
            JsonObject root = JsonParser.parseString(body).getAsJsonObject();
            return new LlmResponse(extractContent(root), extractTokens(root));
        } catch (RuntimeException e) {
            return new LlmResponse("", 0L);
        }
    }

    /**
     * Parse response SSE (OpenAI streaming): mỗi event là dòng {@code data: {chunk}} với
     * {@code choices[0].delta.content}. Nối tất cả {@code content} thành câu trả lời; {@code reasoning_content}
     * (suy luận của model reasoning) chỉ dùng khi không có content. Lấy {@code usage.total_tokens} ở chunk cuối.
     */
    static LlmResponse parseSse(String body) {
        StringBuilder content = new StringBuilder();
        StringBuilder reasoning = new StringBuilder();
        long tokens = 0L;
        for (String line : body.split("\\R")) {
            String s = line.trim();
            if (!s.startsWith("data:")) {
                continue;
            }
            String payload = s.substring(5).trim();
            if (payload.isEmpty() || "[DONE]".equals(payload)) {
                continue;
            }
            try {
                JsonObject chunk = JsonParser.parseString(payload).getAsJsonObject();
                long t = extractTokens(chunk);
                if (t > 0) {
                    tokens = t;
                }
                if (!chunk.has("choices") || !chunk.get("choices").isJsonArray()
                        || chunk.getAsJsonArray("choices").size() == 0) {
                    continue;
                }
                JsonObject choice = chunk.getAsJsonArray("choices").get(0).getAsJsonObject();
                JsonObject d = choice.has("delta") && choice.get("delta").isJsonObject()
                        ? choice.getAsJsonObject("delta")
                        : (choice.has("message") && choice.get("message").isJsonObject()
                                ? choice.getAsJsonObject("message") : null);
                if (d == null) {
                    continue;
                }
                if (d.has("content") && d.get("content").isJsonPrimitive()) {
                    content.append(d.get("content").getAsString());
                }
                if (d.has("reasoning_content") && d.get("reasoning_content").isJsonPrimitive()) {
                    reasoning.append(d.get("reasoning_content").getAsString());
                }
            } catch (RuntimeException ignore) {
                // chunk lỗi → bỏ qua, nối phần còn lại
            }
        }
        return new LlmResponse(content.length() > 0 ? content.toString() : reasoning.toString(), tokens);
    }

    /**
     * Rút content chịu được nhiều biến thể OpenAI-compatible: {@code message.content} (string hoặc
     * null khi tool_call/refusal), mảng content ({@code [{type:text,text:…}]}), hoặc {@code choices[0].text}
     * (completions). Trả "" nếu thật sự không có (sink raw ở client sẽ lộ schema để sửa tiếp).
     */
    static String extractContent(JsonObject root) {
        if (!root.has("choices") || !root.get("choices").isJsonArray()
                || root.getAsJsonArray("choices").size() == 0) {
            return "";
        }
        JsonObject choice = root.getAsJsonArray("choices").get(0).getAsJsonObject();
        if (choice.has("message") && choice.get("message").isJsonObject()) {
            JsonObject msg = choice.getAsJsonObject("message");
            var c = msg.get("content");
            if (c != null && c.isJsonPrimitive()) {
                return c.getAsString();
            }
            if (c != null && c.isJsonArray()) { // content dạng mảng part
                StringBuilder sb = new StringBuilder();
                for (var part : c.getAsJsonArray()) {
                    if (part.isJsonObject() && part.getAsJsonObject().has("text")) {
                        sb.append(part.getAsJsonObject().get("text").getAsString());
                    }
                }
                return sb.toString();
            }
            if (msg.has("reasoning_content") && msg.get("reasoning_content").isJsonPrimitive()) {
                return msg.get("reasoning_content").getAsString(); // vài model reasoning
            }
        }
        if (choice.has("text") && choice.get("text").isJsonPrimitive()) {
            return choice.get("text").getAsString(); // completions API cũ
        }
        return "";
    }

    private static long extractTokens(JsonObject root) {
        if (root.has("usage") && root.get("usage").isJsonObject()) {
            JsonObject usage = root.getAsJsonObject("usage");
            if (usage.has("total_tokens")) {
                return usage.get("total_tokens").getAsLong();
            }
        }
        return 0L;
    }

    private static JsonObject message(String role, String content) {
        JsonObject m = new JsonObject();
        m.addProperty("role", role);
        m.addProperty("content", content);
        return m;
    }
}
