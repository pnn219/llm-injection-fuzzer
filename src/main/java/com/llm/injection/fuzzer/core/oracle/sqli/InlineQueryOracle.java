package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.List;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle INLINE-QUERY cho SQLi (sqlmap technique {@code Q}) — tất định, không I/O.
 *
 * <p>Inline query nhúng subquery {@code (SELECT '<marker>')} vào vị trí một giá trị mà trang phản xạ, nên
 * kết quả subquery hiện ngay trong response bình thường. Về mặt chấm, giống {@link UnionBasedOracle}: chiếu
 * một marker cục bộ an toàn ({@code [A-Za-z0-9_]+}) rồi so hiện/vắng trên 4 response. Khác UNION ở chỗ
 * <b>không cần khớp số cột</b> (không có {@code UNION SELECT NULL,...}), nên thường dễ chốt hơn — chỉ cần
 * một vị trí giá trị cho phép subquery và được echo.</p>
 *
 * <ul>
 *   <li>baseline (không inject);</li>
 *   <li>valid: marker chiếu qua inline subquery;</li>
 *   <li>replay: lặp lại hợp lệ;</li>
 *   <li>control: biến thể không chiếu marker (cùng request, bỏ subquery marker).</li>
 * </ul>
 *
 * <p>Chốt chỉ khi marker xuất hiện ở valid và tái lập ở replay, vắng ở baseline (không có sẵn) và vắng ở
 * control (chứng tỏ là kết quả subquery, không phải input phản xạ nguyên văn), và valid/replay không phải
 * trang lỗi SQL (nhiễu). Không đụng schema/bảng/dữ liệu — chỉ hiện/vắng marker. Marker lấy từ
 * {@code ctx.attribute(}{@link #ATTR_MARKER}{@code )} (controller đặt khi gửi; dùng chung field
 * {@code union_marker} của tool call).</p>
 */
public final class InlineQueryOracle implements Oracle {

    /** Label các leg trong {@link OracleContext}. */
    public static final String LEG_VALID = "valid";
    public static final String LEG_REPLAY = "replay";
    public static final String LEG_CONTROL = "control";

    /** Key attribute chứa marker cục bộ (dùng chung với union_marker của tool call). */
    public static final String ATTR_MARKER = "inline.marker";

    public static final String PROVEN = "INLINE_MARKER_REPRODUCED";
    public static final String INVALID_MARKER = "INLINE_INVALID_MARKER";
    public static final String UNREADABLE_BASELINE = "INLINE_UNREADABLE_BASELINE";
    public static final String UNREADABLE_VALID = "INLINE_UNREADABLE_VALID";
    public static final String UNREADABLE_VALID_REPLAY = "INLINE_UNREADABLE_VALID_REPLAY";
    public static final String UNREADABLE_CONTROL = "INLINE_UNREADABLE_CONTROL";
    public static final String NON_SUCCESS_STATUS = "INLINE_NON_SUCCESS_STATUS";
    public static final String SQL_ERROR_CONFOUNDER = "INLINE_SQL_ERROR_CONFOUNDER";
    public static final String MARKER_ABSENT_VALID = "INLINE_MARKER_ABSENT_VALID";
    public static final String MARKER_NOT_REPRODUCED = "INLINE_MARKER_NOT_REPRODUCED";
    public static final String MARKER_IN_BASELINE = "INLINE_MARKER_IN_BASELINE";
    public static final String MARKER_IN_CONTROL = "INLINE_MARKER_IN_CONTROL";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.INLINE;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        String marker = ctx.attribute(ATTR_MARKER);
        ResponseView baseline = ctx.baseline();
        ResponseView valid = ctx.response(LEG_VALID);
        ResponseView replay = ctx.response(LEG_REPLAY);
        ResponseView control = ctx.response(LEG_CONTROL);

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

        return Verdict.proven(
                VulnType.SQLI,
                Technique.INLINE,
                PROVEN,
                List.of("INLINE_SUBQUERY_DIFFERENTIAL", "marker=" + marker));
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
