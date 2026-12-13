package com.llm.injection.fuzzer.core.tools;

import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.core.controller.PhaseGate;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Tool {@code send_request} (pha Adapt) — gửi payload LLM tự sinh + cặp control, trả 2 leg cho oracle.
 *
 * <p>Args: {@code {trigger_payload, control_payload, ...}}. Gửi qua {@code BurpHttpExecutor}; nếu có
 * {@code ScopeSafetyGuard} chặn (ngoài scope / phá hủy) → {@link ToolResult#blocked}. Không phán.</p>
 */
public final class SendRequestTool implements Tool {

    @Override
    public String name() {
        return PhaseGate.SEND_REQUEST;
    }

    @Override
    public ToolResult execute(String argsJson, ToolContext ctx) {
        JsonObject args = JsonParser.parseString(argsJson).getAsJsonObject();
        String trigger = optString(args, "trigger_payload");
        String control = optString(args, "control_payload");
        if (trigger.isEmpty()) {
            return ToolResult.blocked("missing_trigger_payload"); // LLM trả JSON thiếu field → không crash
        }
        // WAF-bypass: áp các tamper LLM liệt kê ở "transforms" lên payload trước khi gửi (LLM cung cấp payload
        // thường; controller tamper + mã hoá). Scope/destructive check trên payload đã tamper (cái thực gửi) —
        // word-boundary của keyword giữ nguyên nên guard phá-hủy vẫn bắt được DROP/DELETE sau tamper.
        java.util.List<String> tampers = tamperList(args);
        trigger = com.llm.injection.fuzzer.util.WafTamper.applyAll(tampers, trigger);
        control = com.llm.injection.fuzzer.util.WafTamper.applyAll(tampers, control);

        if (ctx.scopeGuard() != null && !ctx.scopeGuard().allows(ctx.baseRequest().url(), trigger)) {
            return ToolResult.blocked("scope_or_destructive");
        }

        // CLAMP theo trần cứng còn lại (như Probe/Confirm): cặp trigger+control = 2 request. Nếu budget chỉ
        // còn 1 thì gửi mỗi trigger (oracle thiếu control → not-proven, nhưng không vượt budget). rem<0 = không
        // giới hạn → gửi đủ cặp. Vòng lặp chính đã chặn chạy khi rem=0 (ceiling) nên ở đây rem>=1.
        int rem = ctx.requestsRemaining();
        ResponseView triggerView = send(ctx, trigger);
        if (rem >= 0 && rem < 2) {
            return ToolResult.of(Map.of(ToolResult.LEG_TRIGGER, List.of(triggerView)));
        }
        ResponseView controlView = send(ctx, control);
        return ToolResult.of(Map.of(
                ToolResult.LEG_TRIGGER, List.of(triggerView),
                ToolResult.LEG_CONTROL, List.of(controlView)));
    }

    private static ResponseView send(ToolContext ctx, String payload) {
        HttpRequest req = ctx.mutator().withPayload(ctx.baseRequest(), ctx.target(), payload);
        return ctx.executor().sendAsView(req);
    }

    /** Lấy chuỗi an toàn (field thiếu/không phải primitive → ""), tránh NPE từ JSON LLM lỗi. */
    private static String optString(JsonObject o, String key) {
        return (o.has(key) && o.get(key).isJsonPrimitive()) ? o.get(key).getAsString() : "";
    }

    /** Danh sách tamper từ mảng {@code transforms} (rỗng nếu thiếu/không phải mảng). */
    static java.util.List<String> tamperList(JsonObject o) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (o.has("transforms") && o.get("transforms").isJsonArray()) {
            for (com.google.gson.JsonElement e : o.getAsJsonArray("transforms")) {
                if (e.isJsonPrimitive()) {
                    out.add(e.getAsString());
                }
            }
        }
        return out;
    }
}
