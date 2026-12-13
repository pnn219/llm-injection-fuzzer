package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.List;
import java.util.Locale;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle ERROR-based cho SQLi — tất định, không I/O.
 *
 * <p>Quy tắc vi sai (port từ {@code engine/sqli/oracle/ErrorOracle} cũ): chốt khi và chỉ khi
 * baseline sạch → trigger lộ chữ ký lỗi DBMS → replay lặp lại đúng chữ ký đó → control (payload
 * trơ) sạch → chữ ký không phải do payload phản xạ (echo). Nhờ baseline+control sạch mà loại
 * được trang luôn-lỗi, và replay khớp mà loại được lỗi ngẫu nhiên.</p>
 *
 * <p>Oracle chỉ <i>chấm</i>; việc gửi lặp để thu trigger/replay/control do controller
 * (ConfirmTool + BurpHttpExecutor) làm.</p>
 */
public final class ErrorBasedOracle implements Oracle {

    /** Label các leg trong {@link OracleContext} mà oracle này đọc. */
    public static final String LEG_TRIGGER = "trigger";
    public static final String LEG_REPLAY = "replay";
    public static final String LEG_CONTROL = "control";

    // Mã lý do (máy-đọc).
    public static final String PROVEN = "ERROR_SIGNATURE_REPRODUCED";
    public static final String UNREADABLE_BASELINE = "ERROR_UNREADABLE_BASELINE";
    public static final String UNREADABLE_TRIGGER = "ERROR_UNREADABLE_TRIGGER";
    public static final String UNREADABLE_REPLAY = "ERROR_UNREADABLE_REPLAY";
    public static final String UNREADABLE_CONTROL = "ERROR_UNREADABLE_CONTROL";
    public static final String BASELINE_SIGNATURE_PRESENT = "ERROR_BASELINE_SIGNATURE_PRESENT";
    public static final String TRIGGER_SIGNATURE_MISSING = "ERROR_TRIGGER_SIGNATURE_MISSING";
    public static final String REPLAY_SIGNATURE_MISSING = "ERROR_REPLAY_SIGNATURE_MISSING";
    public static final String REPLAY_SIGNATURE_MISMATCH = "ERROR_REPLAY_SIGNATURE_MISMATCH";
    public static final String CONTROL_SIGNATURE_PRESENT = "ERROR_CONTROL_SIGNATURE_PRESENT";
    public static final String SIGNATURE_REFLECTED = "ERROR_SIGNATURE_REFLECTED";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.ERROR;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        ResponseView baseline = ctx.baseline();
        ResponseView trigger = ctx.response(LEG_TRIGGER);
        ResponseView replay = ctx.response(LEG_REPLAY);
        ResponseView control = ctx.response(LEG_CONTROL);

        if (baseline == null || !baseline.readable()) {
            return Verdict.notProven(UNREADABLE_BASELINE);
        }
        if (trigger == null || !trigger.readable()) {
            return Verdict.notProven(UNREADABLE_TRIGGER);
        }
        if (replay == null || !replay.readable()) {
            return Verdict.notProven(UNREADABLE_REPLAY);
        }
        if (control == null || !control.readable()) {
            return Verdict.notProven(UNREADABLE_CONTROL);
        }

        if (SqlErrorSignatures.firstMatch(baseline.body()) != null) {
            return Verdict.notProven(BASELINE_SIGNATURE_PRESENT);
        }
        String triggerSignature = SqlErrorSignatures.firstMatch(trigger.body());
        if (triggerSignature == null) {
            return Verdict.notProven(TRIGGER_SIGNATURE_MISSING);
        }
        String replaySignature = SqlErrorSignatures.firstMatch(replay.body());
        if (replaySignature == null) {
            return Verdict.notProven(REPLAY_SIGNATURE_MISSING);
        }
        if (!triggerSignature.equals(replaySignature)) {
            return Verdict.notProven(REPLAY_SIGNATURE_MISMATCH);
        }
        if (SqlErrorSignatures.firstMatch(control.body()) != null) {
            return Verdict.notProven(CONTROL_SIGNATURE_PRESENT);
        }
        if (payloadContainsSignature(ctx.probePayload(), triggerSignature)) {
            return Verdict.notProven(SIGNATURE_REFLECTED);
        }

        return Verdict.proven(
                VulnType.SQLI,
                Technique.ERROR,
                PROVEN,
                List.of("SQL_ERROR_DIFFERENTIAL", "signature=" + triggerSignature));
    }

    private static boolean payloadContainsSignature(String probePayload, String signature) {
        if (probePayload == null || probePayload.isEmpty() || signature == null || signature.isEmpty()) {
            return false;
        }
        return probePayload.toLowerCase(Locale.ROOT).contains(signature);
    }
}
