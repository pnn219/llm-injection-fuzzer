package com.llm.injection.fuzzer.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Helper JSON dùng chung, bọc gson: parse an toàn + đọc field có default.
 * Thuần, không I/O. Tránh lặp lại boilerplate {@code JsonParser}/null-check rải rác (TaskController...).
 */
public final class Json {

    private static final Gson GSON = new Gson();
    private static final Gson PRETTY = new GsonBuilder().setPrettyPrinting().create();

    private Json() {
    }

    public static String toJson(Object value) {
        return GSON.toJson(value);
    }

    public static String toPrettyJson(Object value) {
        return PRETTY.toJson(value);
    }

    /** Parse thành {@link JsonObject}; trả object rỗng nếu chuỗi không phải JSON object (fail-soft). */
    public static JsonObject parseObject(String json) {
        if (json == null) {
            return new JsonObject();
        }
        try {
            JsonElement el = JsonParser.parseString(json);
            return el.isJsonObject() ? el.getAsJsonObject() : new JsonObject();
        } catch (RuntimeException e) {
            return new JsonObject();
        }
    }

    public static boolean isJsonObject(String json) {
        if (json == null) {
            return false;
        }
        try {
            return JsonParser.parseString(json).isJsonObject();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** String của field, hoặc {@code def} nếu thiếu/null/không phải nguyên thủy. */
    public static String getString(JsonObject obj, String key, String def) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull() || !obj.get(key).isJsonPrimitive()) {
            return def;
        }
        return obj.get(key).getAsString();
    }

    /** Long của field, hoặc {@code def} nếu thiếu/không parse được. */
    public static long getLong(JsonObject obj, String key, long def) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull() || !obj.get(key).isJsonPrimitive()) {
            return def;
        }
        try {
            return obj.get(key).getAsLong();
        } catch (NumberFormatException e) {
            return def;
        }
    }

    /** Boolean của field, hoặc {@code def} nếu thiếu/không phải boolean. */
    public static boolean getBoolean(JsonObject obj, String key, boolean def) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull() || !obj.get(key).isJsonPrimitive()) {
            return def;
        }
        try {
            return obj.get(key).getAsBoolean();
        } catch (RuntimeException e) {
            return def;
        }
    }
}
