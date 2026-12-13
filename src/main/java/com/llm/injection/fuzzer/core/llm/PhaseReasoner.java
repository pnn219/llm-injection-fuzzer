package com.llm.injection.fuzzer.core.llm;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import com.google.gson.JsonParser;
import com.llm.injection.fuzzer.core.controller.Phase;
import com.llm.injection.fuzzer.core.controller.PhaseGate;
import com.llm.injection.fuzzer.core.controller.TokenAccountant;

/**
 * Một lượt suy luận LLM cho một pha. Trả {@link ToolCall}
 * (pha action) hoặc JSON quyết định (pha gate).
 *
 * <p><b>Không cầm vòng lặp pha</b> (controller giữ): mỗi lời gọi {@link #reason}
 * là một bước suy luận. Chỉ re-prompt tối đa {@code N} lần khi JSON hỏng
 * rồi trả FAILED để controller fallback. Token cộng vào {@link TokenAccountant}.</p>
 */
public final class PhaseReasoner {

    /** N — số lần re-prompt khi JSON hỏng (tổng N+1 lượt). */
    public static final int DEFAULT_MAX_REPROMPTS = 2;

    private final LlmClient client;
    private final PromptBuilder prompts;
    private final PhaseGate gate;
    private final TokenAccountant tokens;
    private final int maxReprompts;

    public PhaseReasoner(LlmClient client, PromptBuilder prompts, PhaseGate gate, TokenAccountant tokens) {
        this(client, prompts, gate, tokens, DEFAULT_MAX_REPROMPTS);
    }

    public PhaseReasoner(LlmClient client, PromptBuilder prompts, PhaseGate gate,
            TokenAccountant tokens, int maxReprompts) {
        this.client = Objects.requireNonNull(client, "client");
        this.prompts = Objects.requireNonNull(prompts, "prompts");
        this.gate = Objects.requireNonNull(gate, "gate");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        if (maxReprompts < 0) {
            throw new IllegalArgumentException("maxReprompts must be >= 0");
        }
        this.maxReprompts = maxReprompts;
    }

    public ReasonerResult reason(Phase phase, String taskContext) {
        List<FunctionSchema> tools = toolsFor(phase);
        boolean actionPhase = !tools.isEmpty();

        long used = 0L;
        String lastError = null;
        String lastContent = "";
        for (int attempt = 0; attempt <= maxReprompts; attempt++) {
            String ctx = taskContext == null ? "" : taskContext;
            if (lastError != null) {
                ctx = ctx + "\n\n# Your previous reply was not a valid JSON object ("
                        + lastError + "). Return ONLY one valid JSON object for this phase.";
            }
            LlmRequest req = prompts.build(phase, ctx, tools);
            LlmResponse resp = client.complete(req);
            tokens.recordCall();
            long t = resp.tokensUsed();
            if (t == 0) {
                // Fallback: provider không trả usage (vd SSE không bật include_usage) → metric token sẽ 0 âm thầm
                // + trần max_tokens không bao giờ chạm. Ước lượng thô ~ ký tự/4 (prompt chiếm phần lớn) để số liệu
                // không rỗng và budget vẫn hãm. 9router hiện có trả usage nên đây chỉ là lưới an toàn khi đổi provider.
                t = (req.systemPrompt().length() + req.userPrompt().length() + resp.content().length()) / 4L;
            }
            used += t;
            tokens.add(t);

            String content = resp.content();
            lastContent = content;
            String json = extractJson(content); // gỡ ```json fence / prose quanh object (Claude hay bọc)
            if (isJsonObject(json)) {
                if (actionPhase) {
                    return ReasonerResult.toolCall(new ToolCall(tools.get(0).name(), json), used);
                }
                return ReasonerResult.json(json, used);
            }
            lastError = "not a JSON object";
        }
        // Phân loại lý do để báo rõ (không fallback — chỉ reporting): rỗng / model từ chối / JSON hỏng.
        return ReasonerResult.failed(classifyFailure(lastContent, maxReprompts + 1), used);
    }

    /** Diễn giải vì sao reasoner thất bại để user biết hành động (đổi model / sửa prompt). */
    static String classifyFailure(String content, int attempts) {
        String suffix = " after " + attempts + " attempt(s)";
        if (content == null || content.isBlank()) {
            return "LLM returned EMPTY response" + suffix
                    + " - model/provider issue (e.g. free model 'in_progress'); switch to a stable model";
        }
        String lc = content.toLowerCase(java.util.Locale.ROOT);
        if (lc.contains("i cannot") || lc.contains("i can't") || lc.contains("i'm unable")
                || lc.contains("cannot fulfill") || lc.contains("cannot assist")
                || lc.contains("unable to assist") || lc.startsWith("sorry")) {
            return "LLM REFUSED the task" + suffix
                    + " - model declined security testing; use a model that supports authorized pentest";
        }
        return "invalid JSON" + suffix + " - model returned prose / wrong schema";
    }

    private List<FunctionSchema> toolsFor(Phase phase) {
        List<FunctionSchema> schemas = new ArrayList<>();
        for (String tool : gate.allowedTools(phase)) {
            FunctionSchema s = FunctionSchema.forTool(tool);
            if (s != null) {
                schemas.add(s);
            }
        }
        return schemas;
    }

    /**
     * Rút JSON object từ reply LLM: gỡ markdown fence ({@code ```json … ```}) và prose quanh object —
     * nhiều model (Claude) hay bọc fence dù prompt cấm, khiến parse hỏng → reprompt vô ích/tốn budget.
     * Fallback: cắt từ dấu {@code {} đầu tới {@code }} cuối.
     */
    static String extractJson(String content) {
        if (content == null) {
            return "";
        }
        String s = content.trim();
        if (s.startsWith("```")) {
            int nl = s.indexOf('\n');
            if (nl >= 0) {
                s = s.substring(nl + 1); // bỏ dòng ```json
            }
            int fence = s.lastIndexOf("```");
            if (fence >= 0) {
                s = s.substring(0, fence);
            }
            s = s.trim();
        }
        if (isJsonObject(s)) {
            return s;
        }
        int a = s.indexOf('{');
        int b = s.lastIndexOf('}');
        if (a >= 0 && b > a) {
            String sub = s.substring(a, b + 1);
            if (isJsonObject(sub)) {
                return sub;
            }
        }
        return s;
    }

    private static boolean isJsonObject(String content) {
        if (content == null || content.isBlank()) {
            return false;
        }
        try {
            return JsonParser.parseString(content).isJsonObject();
        } catch (RuntimeException e) {
            return false;
        }
    }
}
