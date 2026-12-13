package com.llm.injection.fuzzer.ui.entry;

import burp.api.montoya.logging.Logging;
import com.llm.injection.fuzzer.core.llm.LlmClient;
import com.llm.injection.fuzzer.core.llm.LlmRequest;
import com.llm.injection.fuzzer.core.llm.LlmResponse;

/**
 * Decorator ghi mỗi lời gọi LLM ra Burp → Extensions → ... → Output/Errors, độc lập với UI Swing.
 * Giúp chẩn đoán khi UI không cập nhật: thấy call đi/về + nguyên nhân lỗi thật ngay trong Output/Errors.
 *
 * <p>Đặt ở {@code ui/entry} (không phải core) để được phép import Montoya {@link Logging} mà không phá
 * ràng buộc {@code core/*} không import {@code ui/*} / không phụ thuộc Burp.</p>
 */
public final class LoggingLlmClient implements LlmClient {

    private final LlmClient delegate;
    private final Logging log;
    private final java.util.concurrent.atomic.AtomicInteger seq = new java.util.concurrent.atomic.AtomicInteger();

    public LoggingLlmClient(LlmClient delegate, Logging log) {
        this.delegate = delegate;
        this.log = log;
    }

    @Override
    public LlmResponse complete(LlmRequest request) {
        int n = seq.incrementAndGet();
        long t0 = System.currentTimeMillis();
        int sys = request.systemPrompt() == null ? 0 : request.systemPrompt().length();
        int usr = request.userPrompt() == null ? 0 : request.userPrompt().length();
        int tools = request.tools() == null ? 0 : request.tools().size();
        out("[LLM #" + n + "] → call (system=" + sys + "c, user=" + usr + "c, tools=" + tools + ")");
        try {
            LlmResponse resp = delegate.complete(request);
            long ms = System.currentTimeMillis() - t0;
            int len = resp.content() == null ? 0 : resp.content().length();
            out("[LLM #" + n + "] ← ok (" + resp.tokensUsed() + " tokens, " + len + "c, " + ms + " ms)");
            return resp;
        } catch (RuntimeException e) {
            long ms = System.currentTimeMillis() - t0;
            err("[LLM #" + n + "] ✕ FAILED after " + ms + " ms: " + fullCause(e), e);
            throw e; // Ném lỗi gốc (LLM thật) — không để NPE của logging thay thế/che nguyên nhân
        }
    }

    /**
     * Ghi log an toàn: {@code Logging.logToOutput/logToError} của Burp có thể ném (quan sát thực: NPE do
     * {@code Zt4p.ZB()} null lúc unload/đa luồng). Logging không được phép phá luồng gọi LLM — nuốt mọi lỗi
     * logging (nếu không, 1 lần log hỏng làm 1 LLM call thành công bị coi là lỗi, hoặc che lỗi LLM thật).
     */
    private void out(String msg) {
        if (log == null) {
            return;
        }
        try {
            log.logToOutput(msg);
        } catch (RuntimeException ignored) {
            // Burp logging hỏng → bỏ qua, không được phá luồng chạy thật
        }
    }

    private void err(String msg, Throwable cause) {
        if (log == null) {
            return;
        }
        try {
            log.logToError(msg, cause);
        } catch (RuntimeException ignored) {
            // như trên
        }
    }

    /** Gộp chain cause để lộ lỗi thật (HTTP 401/429/timeout/parse), không chỉ lớp vỏ "LLM call failed". */
    static String fullCause(Throwable e) {
        StringBuilder sb = new StringBuilder();
        for (Throwable t = e; t != null && sb.length() < 400; t = t.getCause()) {
            String m = t.getMessage();
            String part = (m == null || m.isBlank()) ? t.getClass().getSimpleName() : m.trim();
            if (sb.indexOf(part) >= 0) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(" - ");
            }
            sb.append(part);
        }
        return sb.length() == 0 ? "unknown error" : sb.toString();
    }
}
