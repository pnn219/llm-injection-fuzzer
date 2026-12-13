package com.llm.injection.fuzzer.model;

import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Một lần gửi request của agent (doc UI: bảng Results + Logger). Bất biến, chỉ dữ liệu — đủ để hiển
 * thị Param · Payload · Stat · Δt · Verdict và Request/Response.
 *
 * @param seq          số thứ tự tăng dần trong task
 * @param epochMs      thời điểm gửi
 * @param phase        pha phát sinh (Probe/Adapt/Confirm/Recon…)
 * @param param        tên tham số bị fuzz
 * @param payload      payload đã gửi
 * @param method       HTTP method
 * @param status       HTTP status (0 nếu không đọc được)
 * @param elapsedMs    thời gian phản hồi (ms)
 * @param length       độ dài body
 * @param verdict      nhãn kết quả (Signal/Confirmed/None/Control/Baseline/—)
 * @param requestText  request thô (nếu có)
 * @param responseText response thô/tóm tắt (nếu có)
 */
public record Attempt(long seq, long epochMs, String phase, String param, String payload,
        String method, int status, long elapsedMs, int length, String verdict,
        String requestText, String responseText) {

    public static final String V_SIGNAL = "Signal";
    public static final String V_CONFIRMED = "Confirmed";
    public static final String V_NONE = "None";
    public static final String V_CONTROL = "Control";
    public static final String V_BASELINE = "Baseline";

    /** Dựng từ {@link ResponseView} + thông tin gửi; tự tổng hợp responseText. */
    public static Attempt of(long seq, String phase, String param, String payload, String method,
            ResponseView view, String verdict, String requestText) {
        int status = view != null && view.readable() ? view.statusCode() : 0;
        long elapsed = view != null ? view.elapsedMs() : 0L;
        int length = view != null ? view.length() : 0;
        return new Attempt(seq, System.currentTimeMillis(), nz(phase), nz(param), nz(payload),
                nz(method), status, elapsed, length, nz(verdict), nz(requestText), responseText(view));
    }

    private static String responseText(ResponseView view) {
        if (view == null || !view.readable()) {
            return "(no response)";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(view.statusCode());
        if (view.contentType() != null && !view.contentType().isEmpty()) {
            sb.append("\nContent-Type: ").append(view.contentType());
        }
        sb.append("\n\n").append(view.body() == null ? "" : view.body());
        return sb.toString();
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
