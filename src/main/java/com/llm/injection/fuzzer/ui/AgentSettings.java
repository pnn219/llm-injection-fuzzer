package com.llm.injection.fuzzer.ui;

import java.util.LinkedHashMap;
import java.util.Map;

import com.llm.injection.fuzzer.config.ExtensionConfig;
import com.llm.injection.fuzzer.config.SecretStore;
import com.llm.injection.fuzzer.core.controller.BudgetGuard;
import com.llm.injection.fuzzer.core.llm.provider.LlmProvider;
import com.llm.injection.fuzzer.core.llm.provider.LlmProviderConfig;
import com.llm.injection.fuzzer.core.llm.provider.LlmProviders;

/**
 * Cấu hình provider LLM do người dùng chỉnh ở UI (mutable, chia sẻ giữa {@code MainTab} và
 * {@code ContextMenuProvider}). API key nên lưu qua {@code SecretStore} (v1 giữ tạm ở đây).
 *
 * <p>{@code providerType} khớp preset ({@code openai/openrouter/groq/.../azure/anthropic/gemini}) —
 * điều hướng codec + header đặc thù. Nguồn bên-thứ-3 OpenAI-compatible chỉ cần đổi {@code baseUrl}.</p>
 */
public final class AgentSettings {

    private volatile String providerType = "openai";
    private volatile String baseUrl = "https://api.openai.com/v1/chat/completions";
    private volatile String model = "gpt-4o-mini";
    private volatile String apiKey = "";
    private volatile long maxTokens = 8192; // output cap/request — model reasoning (reasoning_content) ăn token trước JSON nên cần headroom rộng; completion JSON thực tế chỉ ~300 token nên tăng trần không tăng chi phí trừ khi model sinh dài
    /** Header tùy chọn dạng "Name: value" mỗi dòng (vd OpenRouter HTTP-Referer/X-Title). */
    private volatile String extraHeadersText = "";

    // Budget (trần cứng) — khớp tab Settings prototype.
    private volatile int maxRequests = 1000; // trần HTTP của bộ thực nghiệm (nâng 500→1000)
    private volatile long budgetTokens = 2_000_000;
    private volatile int maxTimeMin = 40;       // 0 = tắt; 40 phút = trần thời gian thực nghiệm
    private volatile int noProgressSteps = 20;  // 0 = tắt
    private volatile int maxAdaptSteps = 10;    // K: số bước ADAPT / technique (UNION cần nhiều để dò cột)
    // Safety.
    private volatile boolean blockDestructive = true;
    private volatile boolean enforceScope = true;
    private volatile int rateLimitPerSec = 0;   // 0 = không giới hạn
    // Memory. enableRecall = đọc (recall finding/insight + fast-path); enableMemoryWrite = ghi (lưu
    // finding/negative/lesson + credit). Tách riêng để đo: vd cold = tắt đọc nhưng vẫn ghi (tích dữ liệu
    // cho lần sau), hoặc tắt cả hai, hoặc frozen-memory (đọc, không ghi).
    private volatile boolean enableRecall = true;
    private volatile boolean enableMemoryWrite = true;
    private volatile boolean autoSkipKnown = false;
    private volatile int retentionDays = 0;     // 0 = giữ mãi
    // UI.
    private volatile String themeMode = "dark"; // "dark" | "light"

    public String providerType() {
        return providerType;
    }

    public void providerType(String v) {
        this.providerType = v;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public void baseUrl(String v) {
        this.baseUrl = v;
    }

    public String model() {
        return model;
    }

    public void model(String v) {
        this.model = v;
    }

    public String apiKey() {
        return apiKey;
    }

    public void apiKey(String v) {
        this.apiKey = v;
    }

    public long maxTokens() {
        return maxTokens;
    }

    public void maxTokens(long v) {
        this.maxTokens = v;
    }

    public String extraHeadersText() {
        return extraHeadersText;
    }

    public void extraHeadersText(String v) {
        this.extraHeadersText = v == null ? "" : v;
    }

    public int maxRequests() { return maxRequests; }
    public void maxRequests(int v) { this.maxRequests = v; }
    public long budgetTokens() { return budgetTokens; }
    public void budgetTokens(long v) { this.budgetTokens = v; }
    public int maxTimeMin() { return maxTimeMin; }
    public void maxTimeMin(int v) { this.maxTimeMin = v; }
    public int noProgressSteps() { return noProgressSteps; }
    public void noProgressSteps(int v) { this.noProgressSteps = v; }
    public int maxAdaptSteps() { return maxAdaptSteps; }
    public void maxAdaptSteps(int v) { this.maxAdaptSteps = v; }
    public boolean blockDestructive() { return blockDestructive; }
    public void blockDestructive(boolean v) { this.blockDestructive = v; }
    public boolean enforceScope() { return enforceScope; }
    public void enforceScope(boolean v) { this.enforceScope = v; }
    public int rateLimitPerSec() { return rateLimitPerSec; }
    public void rateLimitPerSec(int v) { this.rateLimitPerSec = v; }
    public boolean enableRecall() { return enableRecall; }
    public void enableRecall(boolean v) { this.enableRecall = v; }
    public boolean enableMemoryWrite() { return enableMemoryWrite; }
    public void enableMemoryWrite(boolean v) { this.enableMemoryWrite = v; }
    public boolean autoSkipKnown() { return autoSkipKnown; }
    public void autoSkipKnown(boolean v) { this.autoSkipKnown = v; }
    public int retentionDays() { return retentionDays; }
    public void retentionDays(int v) { this.retentionDays = v; }
    public String themeMode() { return themeMode; }
    public void themeMode(String v) { this.themeMode = v == null ? "dark" : v; }

    /** Dựng {@link ExtensionConfig} từ budget/safety hiện tại (giữ R/K/N + OOB mặc định). */
    public ExtensionConfig toExtensionConfig() {
        return toExtensionConfig(0);
    }

    /** Như trên nhưng cộng {@code extraRequests} vào trần Max requests (dùng cho "Increase budget & continue"). */
    public ExtensionConfig toExtensionConfig(int extraRequests) {
        long maxTimeMs = maxTimeMin <= 0 ? 0L : maxTimeMin * 60_000L;
        return ExtensionConfig.builder()
                .budgetLimits(new BudgetGuard.Limits(
                        Math.max(1, maxRequests + Math.max(0, extraRequests)),
                        Math.max(0, budgetTokens), maxTimeMs, Math.max(0, noProgressSteps)))
                .maxAdaptSteps(Math.max(1, maxAdaptSteps))
                .blockDestructive(blockDestructive)
                .autoSkipKnown(autoSkipKnown)
                .build();
    }

    /** Đủ để gọi LLM: cần base URL + model. API key tùy chọn (endpoint local/9router không cần). */
    public boolean ready() {
        return notBlank(baseUrl) && notBlank(model);
    }

    // --- Lưu/nạp qua SecretStore (persist qua restart Burp) ---

    static final String K_PROVIDER = "llm.providerType";
    static final String K_BASE_URL = "llm.baseUrl";
    static final String K_MODEL = "llm.model";
    static final String K_API_KEY = "llm.apiKey";
    static final String K_EXTRA_HEADERS = "llm.extraHeaders";
    static final String K_MAX_TOKENS = "llm.maxTokens";
    static final String K_MAX_REQUESTS = "budget.maxRequests";
    static final String K_BUDGET_TOKENS = "budget.tokens";
    static final String K_MAX_TIME = "budget.maxTimeMin";
    static final String K_NO_PROGRESS = "budget.noProgressSteps";
    static final String K_MAX_ADAPT = "budget.maxAdaptSteps";
    static final String K_BLOCK_DESTRUCTIVE = "safety.blockDestructive";
    static final String K_ENFORCE_SCOPE = "safety.enforceScope";
    static final String K_RATE_LIMIT = "safety.rateLimitPerSec";
    static final String K_ENABLE_RECALL = "memory.enableRecall";
    static final String K_ENABLE_MEMWRITE = "memory.enableWrite";
    static final String K_AUTO_SKIP = "memory.autoSkipKnown";
    static final String K_RETENTION = "memory.retentionDays";
    static final String K_THEME = "ui.themeMode";

    /** Nạp cấu hình đã lưu (nếu có) đè mặc định. Gọi lúc khởi tạo extension. */
    public void loadFrom(SecretStore store) {
        if (store == null) {
            return;
        }
        store.get(K_PROVIDER).ifPresent(v -> providerType = v);
        store.get(K_BASE_URL).ifPresent(v -> baseUrl = v);
        store.get(K_MODEL).ifPresent(v -> model = v);
        store.get(K_API_KEY).ifPresent(v -> apiKey = v);
        store.get(K_EXTRA_HEADERS).ifPresent(v -> extraHeadersText = v);
        // 1024 (gây cụt JSON) và 4096 là các DEFAULT cũ bị auto-persist — maxTokens không có UI chỉnh nên giá
        // trị lưu chỉ là default cũ, không phải ai cố ý đặt → coi như UNSET, dùng default mới (8192). Giá trị
        // Khác (đặt qua API) vẫn tôn trọng, miễn > 1024.
        store.get(K_MAX_TOKENS).ifPresent(v -> {
            long x = parseLong(v, maxTokens);
            if (x > 1024L && x != 4096L) {
                maxTokens = x;
            }
        });
        store.get(K_MAX_REQUESTS).ifPresent(v -> maxRequests = (int) parseLong(v, maxRequests));
        store.get(K_BUDGET_TOKENS).ifPresent(v -> budgetTokens = parseLong(v, budgetTokens));
        store.get(K_MAX_TIME).ifPresent(v -> maxTimeMin = (int) parseLong(v, maxTimeMin));
        store.get(K_NO_PROGRESS).ifPresent(v -> noProgressSteps = (int) parseLong(v, noProgressSteps));
        store.get(K_MAX_ADAPT).ifPresent(v -> maxAdaptSteps = (int) parseLong(v, maxAdaptSteps));
        store.get(K_BLOCK_DESTRUCTIVE).ifPresent(v -> blockDestructive = Boolean.parseBoolean(v));
        store.get(K_ENFORCE_SCOPE).ifPresent(v -> enforceScope = Boolean.parseBoolean(v));
        store.get(K_RATE_LIMIT).ifPresent(v -> rateLimitPerSec = (int) parseLong(v, rateLimitPerSec));
        store.get(K_ENABLE_RECALL).ifPresent(v -> enableRecall = Boolean.parseBoolean(v));
        store.get(K_ENABLE_MEMWRITE).ifPresent(v -> enableMemoryWrite = Boolean.parseBoolean(v));
        store.get(K_AUTO_SKIP).ifPresent(v -> autoSkipKnown = Boolean.parseBoolean(v));
        store.get(K_RETENTION).ifPresent(v -> retentionDays = (int) parseLong(v, retentionDays));
        store.get(K_THEME).ifPresent(v -> themeMode = v);
    }

    private static long parseLong(String v, long def) {
        try {
            return Long.parseLong(v.trim());
        } catch (RuntimeException e) {
            return def;
        }
    }

    /** Ghi cấu hình hiện tại xuống store (gọi khi bấm Save). */
    public void saveTo(SecretStore store) {
        if (store == null) {
            return;
        }
        store.put(K_PROVIDER, providerType);
        store.put(K_BASE_URL, baseUrl);
        store.put(K_MODEL, model);
        store.put(K_API_KEY, apiKey);
        store.put(K_EXTRA_HEADERS, extraHeadersText);
        store.put(K_MAX_TOKENS, Long.toString(maxTokens));
        store.put(K_MAX_REQUESTS, Integer.toString(maxRequests));
        store.put(K_BUDGET_TOKENS, Long.toString(budgetTokens));
        store.put(K_MAX_TIME, Integer.toString(maxTimeMin));
        store.put(K_NO_PROGRESS, Integer.toString(noProgressSteps));
        store.put(K_MAX_ADAPT, Integer.toString(maxAdaptSteps));
        store.put(K_BLOCK_DESTRUCTIVE, Boolean.toString(blockDestructive));
        store.put(K_ENFORCE_SCOPE, Boolean.toString(enforceScope));
        store.put(K_RATE_LIMIT, Integer.toString(rateLimitPerSec));
        store.put(K_ENABLE_RECALL, Boolean.toString(enableRecall));
        store.put(K_ENABLE_MEMWRITE, Boolean.toString(enableMemoryWrite));
        store.put(K_AUTO_SKIP, Boolean.toString(autoSkipKnown));
        store.put(K_RETENTION, Integer.toString(retentionDays));
        store.put(K_THEME, themeMode);
    }

    public LlmProvider codec() {
        return LlmProviders.codec(providerType);
    }

    public LlmProviderConfig toProviderConfig() {
        LlmProviderConfig.Builder b = LlmProviderConfig.builder(baseUrl)
                .model(model).apiKey(apiKey).maxTokens(maxTokens)
                .extraHeaders(parseHeaders(extraHeadersText));
        // Azure OpenAI: header api-key/không prefix (người dùng đặt providerType=azure nếu cần).
        if ("azure".equalsIgnoreCase(providerType)) {
            b.apiKeyHeader("api-key").apiKeyPrefix("");
        }
        return b.build();
    }

    /** Parse "Name: value" mỗi dòng → map; bỏ dòng rỗng/comment ({@code #}) và dòng thiếu dấu ':'. */
    static Map<String, String> parseHeaders(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null) {
            return out;
        }
        for (String rawLine : text.split("\\R")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            if (!name.isEmpty()) {
                out.put(name, value);
            }
        }
        return out;
    }

    private static boolean notBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }
}
