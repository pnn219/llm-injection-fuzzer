package com.llm.injection.fuzzer.core.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Kết quả chạy một tool: các response đã thu theo leg (map label → danh sách {@link ResponseView}).
 * Controller dùng để dựng {@code OracleContext}; <b>tool không phán</b> (oracle chốt).
 *
 * <p>{@code ok=false} khi bị chặn (ngoài scope / payload phá hủy), kèm {@code note} lý do. Label
 * chung {@link #LEG_TRIGGER}/{@link #LEG_CONTROL}; controller ánh xạ sang leg của oracle theo technique.</p>
 */
public final class ToolResult {

    public static final String LEG_TRIGGER = "trigger";
    public static final String LEG_CONTROL = "control";
    /** Chuỗi baseline thật (gửi request gốc nhiều lần) — cho TimeBasedOracle. */
    public static final String LEG_BASELINE = "baseline";

    private final boolean ok;
    private final String note;
    private final Map<String, List<ResponseView>> responses;
    private final Map<String, List<String>> payloads; // group → payload (song song responses); rỗng nếu không biết

    private ToolResult(boolean ok, String note, Map<String, List<ResponseView>> responses,
            Map<String, List<String>> payloads) {
        this.ok = ok;
        this.note = note == null ? "" : note;
        Map<String, List<ResponseView>> copy = new LinkedHashMap<>();
        responses.forEach((k, v) -> copy.put(k, List.copyOf(v)));
        this.responses = Map.copyOf(copy);
        Map<String, List<String>> pcopy = new LinkedHashMap<>();
        payloads.forEach((k, v) -> pcopy.put(k, List.copyOf(v)));
        this.payloads = Map.copyOf(pcopy);
    }

    public static ToolResult of(Map<String, List<ResponseView>> responses) {
        return new ToolResult(true, "", responses, Map.of());
    }

    /** Kèm payload song song mỗi response (Probe) → controller biết SEED nào tạo tín hiệu để tái dùng. */
    public static ToolResult of(Map<String, List<ResponseView>> responses,
            Map<String, List<String>> payloads) {
        return new ToolResult(true, "", responses, payloads);
    }

    public static ToolResult blocked(String reason) {
        return new ToolResult(false, reason, Map.of(), Map.of());
    }

    public boolean ok() {
        return ok;
    }

    public String note() {
        return note;
    }

    public List<ResponseView> responses(String label) {
        return responses.getOrDefault(label, List.of());
    }

    public Map<String, List<ResponseView>> responses() {
        return responses;
    }

    /** Payload đã gửi cho từng response của label (song song {@link #responses(String)}); rỗng nếu không biết. */
    public List<String> payloads(String label) {
        return payloads.getOrDefault(label, List.of());
    }
}
