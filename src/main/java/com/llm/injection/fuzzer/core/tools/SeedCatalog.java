package com.llm.injection.fuzzer.core.tools;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Nạp seed payload cục bộ từ {@code resources/payloads/sqli/*.json} và render thành payload cụ thể
 * theo nhóm technique (cho {@link FuzzParamsTool} ở pha Probe heuristic).
 *
 * <p>Render template đơn giản (thay {@code {{key}}}): time điền {@code delaySeconds} (true/false),
 * union điền {@code columns}/{@code marker}/{@code n} mặc định. error/boolean là literal.</p>
 */
public final class SeedCatalog {

    private static final Map<String, String> GROUP_FILE = Map.of(
            "error", "error.json",
            "boolean", "boolean.json",
            "time", "time.json",
            "union", "union.json",
            "oob", "oob.json");

    private final Map<String, List<String>> byGroup;

    private SeedCatalog(Map<String, List<String>> byGroup) {
        this.byGroup = byGroup;
    }

    public static SeedCatalog load() {
        Map<String, List<String>> map = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : GROUP_FILE.entrySet()) {
            map.put(e.getKey(), renderGroup(e.getKey(), readSeeds(e.getValue())));
        }
        return new SeedCatalog(Map.copyOf(map));
    }

    public Set<String> groups() {
        return byGroup.keySet();
    }

    /** Payload cụ thể của nhóm (rỗng nếu nhóm lạ). */
    public List<String> payloadsFor(String group) {
        return byGroup.getOrDefault(group, List.of());
    }

    private static JsonArray readSeeds(String file) {
        String path = "/payloads/sqli/" + file;
        try (InputStream in = SeedCatalog.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("Missing seed resource: " + path);
            }
            JsonObject root = JsonParser.parseReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8)).getAsJsonObject();
            return root.getAsJsonArray("seeds");
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load seed: " + path, e);
        }
    }

    private static List<String> renderGroup(String group, JsonArray seeds) {
        List<String> out = new ArrayList<>();
        for (JsonElement el : seeds) {
            JsonObject s = el.getAsJsonObject();
            switch (group) {
                case "error":
                    out.add(s.get("payload").getAsString());
                    break;
                case "boolean":
                    out.add(s.get("primary").getAsString());
                    out.add(s.get("control").getAsString());
                    break;
                case "time": {
                    String tpl = s.get("template").getAsString();
                    out.add(fill(tpl, "delaySeconds", s.get("trueDelaySeconds").getAsString()));
                    out.add(fill(tpl, "delaySeconds", s.get("falseDelaySeconds").getAsString()));
                    break;
                }
                case "union":
                    if (s.has("orderByTemplate")) {
                        out.add(fill(s.get("orderByTemplate").getAsString(), "n", "1"));
                    }
                    if (s.has("unionTemplate")) {
                        String u = fill(s.get("unionTemplate").getAsString(), "columns", "NULL");
                        out.add(u.replace("{{marker}}", "umkprobe"));
                    }
                    break;
                case "oob":
                    // Giữ nguyên {{OOB}}: controller thay bằng domain Collaborator khi xác nhận.
                    out.add(s.get("template").getAsString());
                    break;
                default:
                    break;
            }
        }
        return out;
    }

    private static String fill(String template, String key, String value) {
        return template.replace("{{" + key + "}}", value);
    }
}
