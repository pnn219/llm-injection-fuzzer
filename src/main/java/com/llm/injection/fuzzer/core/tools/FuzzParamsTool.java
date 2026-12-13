package com.llm.injection.fuzzer.core.tools;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.core.controller.PhaseGate;
import com.llm.injection.fuzzer.core.oracle.sqli.SqlErrorSignatures;
import com.llm.injection.fuzzer.core.task.AttemptSink;
import com.llm.injection.fuzzer.http.ParallelDispatcher;
import com.llm.injection.fuzzer.model.Attempt;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Tool {@code fuzz_params} (pha Probe) — gửi song song seed cục bộ theo nhóm technique
 * (heuristic). Payload lấy từ {@link SeedCatalog} (controller render, LLM không tự chế ở Probe).
 *
 * <p>Args: {@code {param, seed_groups:[...]}}. Trả {@link ToolResult} nhóm response theo group để
 * controller đánh giá tín hiệu nhanh (lỗi SQL / timing / diff). Không phán (oracle/heuristic chốt).</p>
 */
public final class FuzzParamsTool implements Tool {

    private final SeedCatalog catalog;

    public FuzzParamsTool(SeedCatalog catalog) {
        this.catalog = Objects.requireNonNull(catalog, "catalog");
    }

    @Override
    public String name() {
        return PhaseGate.FUZZ_PARAMS;
    }

    @Override
    public ToolResult execute(String argsJson, ToolContext ctx) {
        JsonObject args = JsonParser.parseString(argsJson).getAsJsonObject();
        // LLM (JSON mode, nhất là model local) có thể bỏ/hỏng seed_groups → mặc định bộ in-band cơ bản
        // để probe vẫn chạy thay vì NPE làm chết task.
        JsonArray groups = (args.has("seed_groups") && args.get("seed_groups").isJsonArray())
                ? args.getAsJsonArray("seed_groups") : null;
        if (groups == null || groups.size() == 0) {
            groups = new JsonArray();
            for (String g : new String[] {"error", "boolean", "time", "union"}) {
                groups.add(g);
            }
        }
        // Memory-scope DBMS (sqlmap --dbms): controller gắn khi memory đủ tin → bỏ seed của DBMS khác trong
        // nhóm (vd chỉ gửi pg_sleep thay vì cả 4 hàm sleep). Seed không rõ DBMS (generic) luôn giữ.
        String dbmsScope = (args.has("dbms_scope") && !args.get("dbms_scope").isJsonNull())
                ? args.get("dbms_scope").getAsString().toLowerCase(java.util.Locale.ROOT) : "";

        List<HttpRequest> requests = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        List<String> payloads = new ArrayList<>();
        String url = ctx.baseRequest().url();
        int seedTotal = 0;
        int skippedScope = 0;
        int skippedDbms = 0;
        for (JsonElement g : groups) {
            String group = g.getAsString();
            for (String payload : catalog.payloadsFor(group)) {
                seedTotal++;
                if (!dbmsScope.isEmpty()) {
                    String pd = payloadDbms(payload);
                    if (!pd.isEmpty() && !pd.equals(dbmsScope)) {
                        skippedDbms++;
                        continue; // seed thuộc DBMS khác với memory → bỏ (giữ generic)
                    }
                }
                if (ctx.scopeGuard() != null && !ctx.scopeGuard().allows(url, payload)) {
                    skippedScope++;
                    continue;
                }
                requests.add(ctx.mutator().withPayload(ctx.baseRequest(), ctx.target(), payload));
                labels.add(group);
                payloads.add(payload);
            }
        }
        // Trần cứng: không gửi quá số request còn lại (budget). Cap lô seed → không "chạy tràn" quá ngưỡng.
        int remaining = ctx.requestsRemaining();
        int capped = 0;
        if (remaining >= 0 && requests.size() > remaining) {
            capped = requests.size() - remaining;
            int keep = Math.max(0, remaining);
            requests.subList(keep, requests.size()).clear();
            labels.subList(keep, labels.size()).clear();
            payloads.subList(keep, payloads.size()).clear();
        }
        if (requests.isEmpty()) {
            return ToolResult.of(Map.of());
        }

        // Gửi song song có kiểm soát đồng thời + tôn trọng hủy (vẫn qua BurpHttpExecutor).
        List<ResponseView> views = new ParallelDispatcher(ctx.executor(), ctx.maxConcurrency())
                .dispatch(requests, ctx.cancellation());
        Map<String, List<ResponseView>> responses = new LinkedHashMap<>();
        Map<String, List<String>> payloadsByGroup = new LinkedHashMap<>(); // seed↔response → controller biết seed thắng
        int n = Math.min(views.size(), labels.size());
        AttemptSink sink = ctx.attemptSink();
        for (int i = 0; i < n; i++) {
            responses.computeIfAbsent(labels.get(i), k -> new ArrayList<>()).add(views.get(i));
            payloadsByGroup.computeIfAbsent(labels.get(i), k -> new ArrayList<>()).add(payloads.get(i));
            if (sink != null) {
                ResponseView v = views.get(i);
                String verdict = (v.readable() && SqlErrorSignatures.firstMatch(v.body()) != null)
                        ? Attempt.V_SIGNAL : Attempt.V_NONE;
                sink.record(Attempt.of(sink.next(), "PROBE", ctx.target().paramName(), payloads.get(i),
                        requests.get(i).method(), v, verdict, requests.get(i).toString()));
            }
        }
        return ToolResult.of(responses, payloadsByGroup);
    }

    /** DBMS suy từ hàm trong payload (sqlmap-style) để lọc theo dbms_scope: "" nếu generic/không rõ. */
    private static String payloadDbms(String payload) {
        if (payload == null) {
            return "";
        }
        String s = payload.toLowerCase(java.util.Locale.ROOT);
        if (s.contains("pg_sleep") || s.contains("::int") || s.contains("::text")
                || s.contains("dblink")) {
            return "postgresql";
        }
        if (s.contains("dbms_pipe") || s.contains("sysdate") || s.contains("from dual")
                || s.contains("utl_") || s.contains("rownum") || s.contains("xmltype")
                || s.contains("extractvalue")) {
            return "oracle";
        }
        if (s.contains("waitfor") || s.contains("@@version") || s.contains("xp_dirtree")) {
            return "mssql";
        }
        if (s.contains("sleep(") || s.contains("/*!") || s.contains("benchmark(")) {
            return "mysql";
        }
        return "";
    }
}
