package com.llm.injection.fuzzer.core.task;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.sqli.AuthBypassOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.BooleanBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.ErrorBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.InlineQueryOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.StackedQueryOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.TimeBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.UnionBasedOracle;
import com.llm.injection.fuzzer.core.tools.ToolResult;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;

/**
 * Ghép {@link ToolResult} (leg {@code trigger}/{@code control}) + baseline → {@link OracleContext}
 * đúng leg mà từng oracle in-band cần (doc: controller dựng ctx cho ResponseAnalyzer).
 *
 * <p>Thuần. Leg thiếu → {@link ResponseView#unreadable()} (oracle sẽ not-proven, an toàn). OOB đi
 * đường riêng (controller dựng từ {@code CollaboratorClient.poll} + token, không qua đây).</p>
 *
 * <p>[Lưu ý] TIME cần chuỗi baseline: v1 nhân đôi baseline đơn (coi baseline ổn định); chuỗi baseline
 * đo thật là tinh chỉnh sau.</p>
 */
public final class OracleContextMapper {

    private OracleContextMapper() {
    }

    /** Overload tương thích: không truyền controlPayload (chỉ đường marker/các technique khác dùng được). */
    public static OracleContext inBand(Technique technique, ResponseView baseline,
            ToolResult result, String probePayload, String unionMarker) {
        return inBand(technique, baseline, result, probePayload, unionMarker, null);
    }

    public static OracleContext inBand(Technique technique, ResponseView baseline,
            ToolResult result, String probePayload, String unionMarker, String controlPayload) {
        List<ResponseView> trigger = result.responses(ToolResult.LEG_TRIGGER);
        List<ResponseView> control = result.responses(ToolResult.LEG_CONTROL);

        switch (technique) {
            case ERROR: {
                Map<String, ResponseView> legs = new HashMap<>();
                legs.put(ErrorBasedOracle.LEG_TRIGGER, at(trigger, 0));
                legs.put(ErrorBasedOracle.LEG_REPLAY, at(trigger, trigger.size() > 1 ? 1 : 0));
                legs.put(ErrorBasedOracle.LEG_CONTROL, at(control, 0));
                return OracleContext.of(baseline, legs, probePayload);
            }
            case BOOLEAN: {
                Map<String, List<ResponseView>> legs = new HashMap<>();
                legs.put(BooleanBasedOracle.LEG_PRIMARY, trigger);
                legs.put(BooleanBasedOracle.LEG_CONTROL, control);
                return OracleContext.ofRepeated(baseline, legs, probePayload);
            }
            case AUTH: {
                // Auth-bypass: trigger (bypass) vs control (không bypass), nhiều vòng — cùng leg boolean.
                Map<String, List<ResponseView>> legs = new HashMap<>();
                legs.put(AuthBypassOracle.LEG_TRIGGER, trigger);
                legs.put(AuthBypassOracle.LEG_CONTROL, control);
                return OracleContext.ofRepeated(baseline, legs, probePayload);
            }
            case TIME: {
                // Baseline-series thật nếu tool thu được; nếu không, tạm nhân đôi baseline đơn.
                List<ResponseView> baselineSeries = result.responses(ToolResult.LEG_BASELINE);
                if (baselineSeries.isEmpty()) {
                    baselineSeries = List.of(baseline, baseline);
                }
                Map<String, List<ResponseView>> legs = new HashMap<>();
                legs.put(TimeBasedOracle.LEG_BASELINE, baselineSeries);
                legs.put(TimeBasedOracle.LEG_DELAY, trigger);
                legs.put(TimeBasedOracle.LEG_CONTROL, control);
                return OracleContext.ofRepeated(baseline, legs, probePayload);
            }
            case STACKED: {
                // Stacked chốt bằng trễ của câu lệnh thứ 2 (;-stacked) → leg y hệt TIME; oracle uỷ quyền Time.
                List<ResponseView> baselineSeries = result.responses(ToolResult.LEG_BASELINE);
                if (baselineSeries.isEmpty()) {
                    baselineSeries = List.of(baseline, baseline);
                }
                Map<String, List<ResponseView>> legs = new HashMap<>();
                legs.put(StackedQueryOracle.LEG_BASELINE, baselineSeries);
                legs.put(StackedQueryOracle.LEG_DELAY, trigger);
                legs.put(StackedQueryOracle.LEG_CONTROL, control);
                return OracleContext.ofRepeated(baseline, legs, probePayload);
            }
            case UNION: {
                // Dùng FULL list (R vòng ở CONFIRM): marker path lấy valid=[0]/replay=[1]; count-confirm kiểm
                // Mọi control-leg lỗi + mọi valid-leg sạch → chống 500 chập chờn, chốt ở CONFIRM R vòng.
                Map<String, List<ResponseView>> legs = new HashMap<>();
                legs.put(UnionBasedOracle.LEG_VALID, trigger);
                legs.put(UnionBasedOracle.LEG_CONTROL, control);
                return OracleContext.ofRepeated(baseline, legs, probePayload)
                        .withAttribute(UnionBasedOracle.ATTR_MARKER, unionMarker == null ? "" : unionMarker)
                        .withAttribute(UnionBasedOracle.ATTR_VALID_PAYLOAD, probePayload == null ? "" : probePayload)
                        .withAttribute(UnionBasedOracle.ATTR_CONTROL_PAYLOAD,
                                controlPayload == null ? "" : controlPayload);
            }
            case INLINE: {
                // Giống UNION về leg (valid/replay/control + marker), nhưng marker đến từ inline subquery
                // (SELECT '<marker>'), không cần khớp số cột. Dùng chung field union_marker của tool call.
                Map<String, ResponseView> legs = new HashMap<>();
                legs.put(InlineQueryOracle.LEG_VALID, at(trigger, 0));
                legs.put(InlineQueryOracle.LEG_REPLAY, at(trigger, trigger.size() > 1 ? 1 : 0));
                legs.put(InlineQueryOracle.LEG_CONTROL, at(control, 0));
                return OracleContext.of(baseline, legs, probePayload)
                        .withAttribute(InlineQueryOracle.ATTR_MARKER, unionMarker == null ? "" : unionMarker);
            }
            case OOB:
            default:
                throw new IllegalArgumentException("OOB builds its own ctx from CollaboratorClient, not via inBand");
        }
    }

    private static ResponseView at(List<ResponseView> list, int i) {
        return (list != null && i >= 0 && i < list.size()) ? list.get(i) : ResponseView.unreadable();
    }
}
