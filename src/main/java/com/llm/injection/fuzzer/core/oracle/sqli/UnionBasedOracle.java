package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.List;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle UNION-marker cho SQLi — tất định, không I/O.
 *
 * <p>Port từ {@code engine/sqli/oracle/UnionMarkerOracle}. Chấm vi sai chiếu marker của một marker
 * cục bộ an toàn ({@code [A-Za-z0-9_]+}, chiếu như hằng chuỗi với cột hằng/NULL) trên 4 response:</p>
 * <ul>
 *   <li>baseline (không inject);</li>
 *   <li>valid: marker chiếu ở số cột hợp lệ {@code N};</li>
 *   <li>replay: lặp lại hợp lệ ở {@code N};</li>
 *   <li>control: marker ở số cột không hợp lệ {@code M} (cùng marker).</li>
 * </ul>
 *
 * <p>Chốt UNION chỉ khi marker xuất hiện ở valid và tái lập ở replay, vắng ở baseline (không có sẵn),
 * vắng ở control (là chiếu cột thật, không phải input phản xạ), và valid/replay không phải trang lỗi
 * SQL (nhiễu). Không đụng schema/bảng/cột/dữ liệu/credential/file/mạng/OOB — chỉ hiện/vắng marker.</p>
 *
 * <p>Marker lấy từ {@code ctx.attribute(}{@link #ATTR_MARKER}{@code )} (controller đặt khi gửi).</p>
 */
public final class UnionBasedOracle implements Oracle {

    /** Label các leg trong {@link OracleContext}. */
    public static final String LEG_VALID = "valid";
    public static final String LEG_REPLAY = "replay";
    public static final String LEG_CONTROL = "control";

    /** Key attribute chứa marker cục bộ. */
    public static final String ATTR_MARKER = "union.marker";
    /** Payload trigger (valid) + control — để chốt differential số cột khi lab không in data (marker không hiện). */
    public static final String ATTR_VALID_PAYLOAD = "union.validPayload";
    public static final String ATTR_CONTROL_PAYLOAD = "union.controlPayload";

    public static final String PROVEN = "UNION_MARKER_REPRODUCED";
    /** Chốt UNION không qua data (lab "determining columns"…): UNION SELECT đúng số cột chạy sạch (200), số cột
     *  khác lỗi → backend parse & thực thi UNION, nhạy số cột = injectable. Không cần marker hiện ra. */
    public static final String COLUMN_COUNT_CONFIRMED = "UNION_COLUMN_COUNT_CONFIRMED";
    public static final String INVALID_MARKER = "UNION_INVALID_MARKER";
    public static final String UNREADABLE_BASELINE = "UNION_UNREADABLE_BASELINE";
    public static final String UNREADABLE_VALID = "UNION_UNREADABLE_VALID";
    public static final String UNREADABLE_VALID_REPLAY = "UNION_UNREADABLE_VALID_REPLAY";
    public static final String UNREADABLE_CONTROL = "UNION_UNREADABLE_CONTROL";
    public static final String NON_SUCCESS_STATUS = "UNION_NON_SUCCESS_STATUS";
    public static final String SQL_ERROR_CONFOUNDER = "UNION_SQL_ERROR_CONFOUNDER";
    public static final String MARKER_ABSENT_VALID = "UNION_MARKER_ABSENT_VALID";
    public static final String MARKER_NOT_REPRODUCED = "UNION_MARKER_NOT_REPRODUCED";
    public static final String MARKER_IN_BASELINE = "UNION_MARKER_IN_BASELINE";
    public static final String MARKER_IN_CONTROL = "UNION_MARKER_IN_CONTROL";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.UNION;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        ResponseView baseline = ctx.baseline();
        java.util.List<ResponseView> valids = ctx.responses(LEG_VALID);
        java.util.List<ResponseView> controls = ctx.responses(LEG_CONTROL);
        ResponseView valid = valids.isEmpty() ? ResponseView.unreadable() : valids.get(0);
        ResponseView control = controls.isEmpty() ? ResponseView.unreadable() : controls.get(0);
        // replay: production (ofRepeated) → vòng thứ 2 của valid list; test/of (leg riêng) → LEG_REPLAY; else valid.
        ResponseView replay;
        if (valids.size() > 1) {
            replay = valids.get(1);
        } else {
            java.util.List<ResponseView> replayLeg = ctx.responses(LEG_REPLAY);
            replay = replayLeg.isEmpty() ? valid : replayLeg.get(0);
        }

        // Đường 1 (mạnh nhất): chốt qua MARKER reproduced — lab có in data truy vấn.
        Verdict byMarker = judgeByMarker(ctx, baseline, valid, replay, control);
        if (byMarker.proven()) {
            return byMarker;
        }
        // Đường 2 (fallback): lab không in data (determining-columns…) → marker không hiện. Chốt bằng differential
        // Số cột: UNION SELECT đúng số cột chạy sạch (200) vs số cột khác lỗi → UNION injectable. Chốt chỉ khi
        // Mọi valid-leg sạch và mọi control-leg lỗi (ở CONFIRM = R vòng → chống 500 chập chờn; ở ADAPT = 1 vòng,
        // chỉ tạm để route xuống CONFIRM). Không fire → giữ lý do not-proven của đường marker.
        Verdict byCount = judgeByColumnCount(ctx, baseline, valids, controls);
        return byCount != null ? byCount : byMarker;
    }

    /** Đường MARKER (nguyên bản): chốt khi marker hiện ở valid+replay, vắng baseline+control, no SQL error. */
    private Verdict judgeByMarker(OracleContext ctx, ResponseView baseline, ResponseView valid,
            ResponseView replay, ResponseView control) {
        String marker = ctx.attribute(ATTR_MARKER);
        if (!UnionMarker.isValid(marker)) {
            return Verdict.notProven(INVALID_MARKER);
        }
        if (!readable(baseline)) {
            return Verdict.notProven(UNREADABLE_BASELINE);
        }
        if (!readable(valid)) {
            return Verdict.notProven(UNREADABLE_VALID);
        }
        if (!readable(replay)) {
            return Verdict.notProven(UNREADABLE_VALID_REPLAY);
        }
        if (!readable(control)) {
            return Verdict.notProven(UNREADABLE_CONTROL);
        }
        if (!successClass(baseline) || !successClass(valid) || !successClass(replay)) {
            return Verdict.notProven(NON_SUCCESS_STATUS);
        }
        if (hasSqlError(valid) || hasSqlError(replay)) {
            return Verdict.notProven(SQL_ERROR_CONFOUNDER);
        }
        if (!containsMarker(valid, marker)) {
            return Verdict.notProven(MARKER_ABSENT_VALID);
        }
        if (!containsMarker(replay, marker)) {
            return Verdict.notProven(MARKER_NOT_REPRODUCED);
        }
        if (containsMarker(baseline, marker)) {
            return Verdict.notProven(MARKER_IN_BASELINE);
        }
        if (containsMarker(control, marker)) {
            return Verdict.notProven(MARKER_IN_CONTROL);
        }
        return Verdict.proven(VulnType.SQLI, Technique.UNION, PROVEN,
                List.of("UNION_COLUMN_DIFFERENTIAL", "marker=" + marker));
    }

    /**
     * Đường số cột (chốt UNION không cần data hiện ra). Trả {@code null} nếu không đủ điều kiện (đường marker
     * giữ nguyên lý do). Sound: cần hai payload {@code UNION SELECT} khác số cột — cái đúng (valid) chạy sạch
     * (2xx, no SQL error), cái khác (control) lỗi (5xx hoặc SQL error) — baseline sạch. Param không injectable
     * thì đổi số cột không gây flip (payload inert) → không fire. Theo sqlmap/PortSwigger (determining columns).
     */
    private Verdict judgeByColumnCount(OracleContext ctx, ResponseView baseline,
            java.util.List<ResponseView> valids, java.util.List<ResponseView> controls) {
        int validCols = unionColumnCount(ctx.attribute(ATTR_VALID_PAYLOAD));
        int controlCols = unionColumnCount(ctx.attribute(ATTR_CONTROL_PAYLOAD));
        if (validCols < 1 || controlCols < 1 || validCols == controlCols) {
            return null; // cần 2 UNION SELECT khác số cột (không thì không phải differential số cột)
        }
        if (valids.isEmpty() || controls.isEmpty()) {
            return null;
        }
        if (!readable(baseline) || !successClass(baseline) || hasSqlError(baseline)) {
            return null; // baseline phải là trang hợp lệ (không nhiễu)
        }
        // Mọi valid-leg (R vòng ở CONFIRM) phải chạy sạch — UNION đúng số cột tái lập ổn định.
        for (ResponseView v : valids) {
            if (!readable(v) || !successClass(v) || hasSqlError(v)) {
                return null;
            }
        }
        // Mọi control-leg (số cột khác) phải lỗi (5xx hoặc SQL error) — ở CONFIRM R vòng đều lỗi → không phải
        // 500 chập chờn; nếu bất kỳ control nào lại 200-sạch thì không phân biệt được → abstain (giữ sound).
        for (ResponseView c : controls) {
            if (!readable(c)) {
                return null;
            }
            if (successClass(c) && !hasSqlError(c)) {
                return null;
            }
        }
        return Verdict.proven(VulnType.SQLI, Technique.UNION, COLUMN_COUNT_CONFIRMED,
                List.of("UNION_COLUMN_COUNT_DIFFERENTIAL", "columns=" + validCols,
                        "wrong_count=" + controlCols, "control_rounds=" + controls.size()));
    }

    /** Số cột của một payload {@code UNION [ALL] SELECT ...}; -1 nếu không phải dạng UNION SELECT (vd ORDER BY). */
    static int unionColumnCount(String payload) {
        if (payload == null) {
            return -1;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(?is)union\\s+(?:all\\s+)?select\\s+(.*?)(?:--|#|;|$)").matcher(payload);
        if (!m.find()) {
            return -1;
        }
        String proj = m.group(1).trim();
        if (proj.isEmpty()) {
            return -1;
        }
        return splitTopLevelCommas(proj).length;
    }

    /** Tách danh sách projection theo dấu phẩy TOP-LEVEL (bỏ phẩy trong ngoặc tròn / trong nháy đơn). */
    static String[] splitTopLevelCommas(String s) {
        java.util.List<String> out = new java.util.ArrayList<>();
        int depth = 0;
        boolean inq = false;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'') {
                inq = !inq;
            } else if (!inq && c == '(') {
                depth++;
            } else if (!inq && c == ')') {
                depth = Math.max(0, depth - 1);
            }
            if (!inq && depth == 0 && c == ',') {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        out.add(cur.toString());
        return out.toArray(new String[0]);
    }

    private static boolean readable(ResponseView v) {
        return v != null && v.readable();
    }

    private static boolean successClass(ResponseView v) {
        int status = v.statusCode();
        return status >= 200 && status < 400;
    }

    private static boolean hasSqlError(ResponseView v) {
        return SqlErrorSignatures.firstMatch(v.body()) != null;
    }

    private static boolean containsMarker(ResponseView v, String marker) {
        String body = v.body();
        return body != null && body.contains(marker);
    }
}
