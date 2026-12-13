package com.llm.injection.fuzzer.core.oracle;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Dữ liệu controller đưa cho oracle chấm (ctx = baseline + reqs + resps + tương tác OOB).
 *
 * <p>Bất biến, không I/O. Mỗi <i>label</i> ánh xạ tới một hoặc nhiều response (dạng danh sách có thứ
 * tự), phục vụ cả oracle 1-leg (Error: trigger/replay/control) lẫn xác nhận lặp R vòng
 * (Boolean/Time: primary[]/control[]). Tương tác OOB đi qua {@link #oobInteractions()} cho
 * {@code OutOfBandOracle}; rỗng với các oracle in-band.</p>
 *
 * <p>Response thô dùng {@link ResponseView} (ở {@code model/}); memory hash bằng
 * {@code model/ResponseFingerprint} tính từ cùng DTO.</p>
 */
public final class OracleContext {

    private final ResponseView baseline;
    private final Map<String, List<ResponseView>> responses;
    private final List<OobInteraction> oobInteractions;
    private final String probePayload;
    private final Map<String, String> attributes;

    private OracleContext(ResponseView baseline, Map<String, List<ResponseView>> responses,
            List<OobInteraction> oobInteractions, String probePayload, Map<String, String> attributes) {
        this.baseline = Objects.requireNonNull(baseline, "baseline");
        Map<String, List<ResponseView>> copy = new LinkedHashMap<>();
        for (Map.Entry<String, List<ResponseView>> e : responses.entrySet()) {
            copy.put(e.getKey(), List.copyOf(e.getValue()));
        }
        this.responses = Map.copyOf(copy);
        this.oobInteractions = List.copyOf(oobInteractions);
        this.probePayload = probePayload == null ? "" : probePayload;
        this.attributes = Map.copyOf(attributes);
    }

    /** Một response mỗi label (oracle 1-leg như Error). */
    public static OracleContext of(ResponseView baseline, Map<String, ResponseView> responses,
            String probePayload) {
        Map<String, List<ResponseView>> wrapped = new LinkedHashMap<>();
        for (Map.Entry<String, ResponseView> e : responses.entrySet()) {
            wrapped.put(e.getKey(), List.of(e.getValue()));
        }
        return new OracleContext(baseline, wrapped, List.of(), probePayload, Map.of());
    }

    /** Nhiều response mỗi label (xác nhận lặp R vòng như Boolean/Time). */
    public static OracleContext ofRepeated(ResponseView baseline,
            Map<String, List<ResponseView>> responses, String probePayload) {
        return new OracleContext(baseline, responses, List.of(), probePayload, Map.of());
    }

    /**
     * Trả về bản sao có thêm một scalar oracle-specific (vd marker cho Union). Bất biến.
     */
    public OracleContext withAttribute(String key, String value) {
        Map<String, String> next = new LinkedHashMap<>(this.attributes);
        next.put(key, value);
        return new OracleContext(baseline, responses, oobInteractions, probePayload, next);
    }

    /** Trả về bản sao gắn danh sách tương tác OOB đã thu (cho {@code OutOfBandOracle}). Bất biến. */
    public OracleContext withOobInteractions(List<OobInteraction> interactions) {
        return new OracleContext(baseline, responses, interactions, probePayload, attributes);
    }

    public ResponseView baseline() {
        return baseline;
    }

    /** Response đầu tiên của label (hoặc null nếu chưa có) — tiện cho oracle 1-leg. */
    public ResponseView response(String label) {
        List<ResponseView> list = responses.get(label);
        return (list == null || list.isEmpty()) ? null : list.get(0);
    }

    /** Toàn bộ response của label theo thứ tự (rỗng nếu chưa có). */
    public List<ResponseView> responses(String label) {
        List<ResponseView> list = responses.get(label);
        return list == null ? List.of() : list;
    }

    public List<OobInteraction> oobInteractions() {
        return oobInteractions;
    }

    /** Payload đã gửi ở leg trigger (để loại phản xạ echo khỏi bằng chứng lỗi). */
    public String probePayload() {
        return probePayload;
    }

    /** Scalar oracle-specific theo key (vd marker cho Union), hoặc null nếu chưa đặt. */
    public String attribute(String key) {
        return attributes.get(key);
    }
}
