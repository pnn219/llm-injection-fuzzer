package com.llm.injection.fuzzer.core.tools;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.core.controller.PhaseGate;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Tool {@code confirm} (pha Confirm) — <b>chỉ gửi lặp</b> cặp trigger/control {@code R} lần
 * ({@code ctx.confirmRepeats()}), trả các leg cho oracle chốt nhất quán. Verdict do oracle, tool
 * không tự phán. R do controller cố định, không phải LLM.
 */
public final class ConfirmTool implements Tool {

    @Override
    public String name() {
        return PhaseGate.CONFIRM;
    }

    @Override
    public ToolResult execute(String argsJson, ToolContext ctx) {
        JsonObject args = JsonParser.parseString(argsJson).getAsJsonObject();
        String trigger = optString(args, "trigger_payload");
        String control = optString(args, "control_payload");
        if (trigger.isEmpty()) {
            return ToolResult.blocked("missing_trigger_payload"); // LLM trả JSON thiếu field → không crash
        }
        // WAF-bypass: áp tamper ("transforms") nhất quán với Adapt — confirm lặp lại cùng payload đã tamper.
        java.util.List<String> tampers = SendRequestTool.tamperList(args);
        trigger = com.llm.injection.fuzzer.util.WafTamper.applyAll(tampers, trigger);
        control = com.llm.injection.fuzzer.util.WafTamper.applyAll(tampers, control);
        // Time-based và stacked (chốt bằng trễ của câu lệnh thứ 2 → uỷ quyền TimeBasedOracle) cần chuỗi
        // baseline thật (gửi request gốc R lần) để đo jitter. Thiếu → oracle phải dùng fallback
        // baseline nhân-đôi (jitter=0 giả) nên dễ sai; cấp chuỗi thật cho cả hai.
        String tech = optString(args, "technique");
        boolean needsBaselineSeries = "time".equalsIgnoreCase(tech) || "stacked".equalsIgnoreCase(tech);

        if (ctx.scopeGuard() != null && !ctx.scopeGuard().allows(ctx.baseRequest().url(), trigger)) {
            return ToolResult.blocked("scope_or_destructive");
        }

        List<ResponseView> triggers = new ArrayList<>();
        List<ResponseView> controls = new ArrayList<>();
        List<ResponseView> baselines = new ArrayList<>();
        // CLAMP theo trần cứng còn lại (như FuzzParamsTool ở Probe): mỗi vòng gửi perRound request
        // (trigger+control, +baseline nếu time/stacked). Giới hạn số vòng để tổng gửi không vượt budget.
        // rem<0 = không giới hạn.
        int perRound = needsBaselineSeries ? 3 : 2;
        int rounds = ctx.confirmRepeats();
        int rem = ctx.requestsRemaining();
        if (rem >= 0) {
            rounds = Math.min(rounds, rem / perRound);
        }
        for (int i = 0; i < rounds; i++) {
            if (ctx.cancelled()) {
                break;
            }
            triggers.add(send(ctx, trigger));
            controls.add(send(ctx, control));
            if (needsBaselineSeries) {
                baselines.add(ctx.executor().sendAsView(ctx.baseRequest())); // baseline gốc (jitter thật)
            }
        }
        Map<String, List<ResponseView>> legs = new LinkedHashMap<>();
        legs.put(ToolResult.LEG_TRIGGER, triggers);
        legs.put(ToolResult.LEG_CONTROL, controls);
        if (!baselines.isEmpty()) {
            legs.put(ToolResult.LEG_BASELINE, baselines);
        }
        return ToolResult.of(legs);
    }

    private static ResponseView send(ToolContext ctx, String payload) {
        HttpRequest req = ctx.mutator().withPayload(ctx.baseRequest(), ctx.target(), payload);
        return ctx.executor().sendAsView(req);
    }

    /** Lấy chuỗi an toàn (field thiếu/không phải primitive → ""), tránh NPE từ JSON LLM lỗi. */
    private static String optString(JsonObject o, String key) {
        return (o.has(key) && o.get(key).isJsonPrimitive()) ? o.get(key).getAsString() : "";
    }
}
