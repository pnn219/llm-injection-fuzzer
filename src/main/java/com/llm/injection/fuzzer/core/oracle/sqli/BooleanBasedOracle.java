package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.List;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.VulnType;
import com.llm.injection.fuzzer.util.Diff;

/**
 * Oracle BOOLEAN-based cho SQLi — tất định, không I/O.
 *
 * <p>Xác nhận qua <b>R vòng</b>: true/false phải khác nhau ổn định ở cả R lần.
 * Chốt BOOLEAN khi và chỉ khi, trên mọi vòng của một cặp PRIMARY(true)/CONTROL(false) tin cậy:</p>
 * <ul>
 *   <li>baseline và mọi response đọc được + status lớp thành công (2xx/3xx);</li>
 *   <li>mỗi vai có cụm đa số ổn định (đại diện) tái lập lẫn nhau
 *       (≥ {@link #WITHIN_ROLE_MIN_SIMILARITY}) — chịu được biến động một-lần (request đầu warm-up/CSRF);</li>
 *   <li>đại diện PRIMARY vs đại diện CONTROL tách biệt rõ (≤ {@link #CROSS_ROLE_MAX_SIMILARITY}) — đây là
 *       bằng chứng điều kiện boolean được DB đánh giá;</li>
 *   <li>ít nhất một vai khác baseline — injection thực sự đổi kết quả (AND-based: FALSE=rỗng≠baseline;
 *       OR-based: TRUE=tất cả≠baseline). Không đòi riêng CONTROL≠baseline để khỏi loại nhầm OR-based.</li>
 * </ul>
 *
 * <p><b>Không</b> yêu cầu PRIMARY ≈ baseline: ca "retrieval of hidden data" (payload bình luận hóa đuôi
 * query, vd {@code ' AND 1=1-- -} lộ thêm hàng) khiến TRUE ≠ baseline nhưng vẫn là SQLi thật. Bằng chứng
 * sound là <b>chênh lệch TRUE/FALSE tái lập + tách biệt</b> (chuẩn sqlmap): hai payload chỉ khác tautology/
 * mâu thuẫn (1=1 vs 1=2) — nếu không inject thì cho cùng response → không "separated" → không chốt.</p>
 *
 * <p>Khác status trơ, khác độ dài trơ, 4xx/5xx, hay biến động một-lần đều không phải bằng chứng.
 * Tương đồng dùng helper chung {@link Diff}. Ngưỡng là hằng số chứng minh tất định bảo thủ, không
 * phải số đo độ chính xác hiệu chỉnh thực nghiệm.</p>
 */
public final class BooleanBasedOracle implements Oracle {

    /** Label các leg trong {@link OracleContext}: PRIMARY = điều kiện TRUE, CONTROL = điều kiện FALSE. */
    public static final String LEG_PRIMARY = "primary";
    public static final String LEG_CONTROL = "control";

    /** Số vòng tối thiểu mỗi vai để loại biến động một-lần. */
    public static final int MIN_ROUNDS = 2;

    public static final double WITHIN_ROLE_MIN_SIMILARITY = 0.95;
    public static final double CROSS_ROLE_MAX_SIMILARITY = 0.90;

    public static final String PROVEN = "BOOLEAN_PAIR_REPRODUCED";
    public static final String PROVEN_CONDITIONAL_ERROR = "BOOLEAN_CONDITIONAL_ERROR";
    public static final String UNREADABLE_BASELINE = "BOOLEAN_UNREADABLE_BASELINE";
    public static final String INSUFFICIENT_ROUNDS = "BOOLEAN_INSUFFICIENT_ROUNDS";
    public static final String ROUND_COUNT_MISMATCH = "BOOLEAN_ROUND_COUNT_MISMATCH";
    public static final String UNREADABLE_PRIMARY = "BOOLEAN_UNREADABLE_PRIMARY";
    public static final String UNREADABLE_CONTROL = "BOOLEAN_UNREADABLE_CONTROL";
    public static final String NON_SUCCESS_STATUS = "BOOLEAN_NON_SUCCESS_STATUS";
    public static final String PRIMARY_NOT_REPRODUCED = "BOOLEAN_PRIMARY_NOT_REPRODUCED";
    public static final String CONTROL_NOT_REPRODUCED = "BOOLEAN_CONTROL_NOT_REPRODUCED";
    public static final String CROSS_ROLE_TOO_SIMILAR = "BOOLEAN_CROSS_ROLE_TOO_SIMILAR";
    public static final String CONTROL_LIKE_BASELINE = "BOOLEAN_CONTROL_LIKE_BASELINE";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.BOOLEAN;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        ResponseView baseline = ctx.baseline();
        List<ResponseView> primaries = ctx.responses(LEG_PRIMARY);
        List<ResponseView> controls = ctx.responses(LEG_CONTROL);

        if (!readable(baseline)) {
            return Verdict.notProven(UNREADABLE_BASELINE);
        }
        if (primaries.size() < MIN_ROUNDS || controls.size() < MIN_ROUNDS) {
            return Verdict.notProven(INSUFFICIENT_ROUNDS);
        }
        if (primaries.size() != controls.size()) {
            return Verdict.notProven(ROUND_COUNT_MISMATCH);
        }
        for (ResponseView p : primaries) {
            if (!readable(p)) {
                return Verdict.notProven(UNREADABLE_PRIMARY);
            }
        }
        for (ResponseView c : controls) {
            if (!readable(c)) {
                return Verdict.notProven(UNREADABLE_CONTROL);
            }
        }

        // CONDITIONAL-ERRORS (PortSwigger blind-via-error): TRUE → trang bình thường (2xx), FALSE → lỗi
        // DB (5xx), hoặc ngược lại — tín hiệu là chênh lệch STATUS-CLASS, không phải độ dài. Chốt khi một
        // vai toàn 2xx và vai kia toàn 5xx (ổn định mọi vòng → loại 500 chập chờn). Sound: cặp chỉ khác
        // tautology/contradiction; không inject thì cùng status → không tách.
        boolean pSucc = allSuccess(primaries);
        boolean cSucc = allSuccess(controls);
        boolean pErr = allServerError(primaries);
        boolean cErr = allServerError(controls);
        if (successClass(baseline) && ((pSucc && cErr) || (pErr && cSucc))) {
            return Verdict.proven(VulnType.SQLI, Technique.BOOLEAN, PROVEN_CONDITIONAL_ERROR,
                    List.of("BOOLEAN_STATUS_DIFFERENTIAL", "rounds=" + primaries.size(),
                            "primary=" + (pSucc ? "2xx" : "5xx") + ",control=" + (cSucc ? "2xx" : "5xx")));
        }

        if (!successClass(baseline) || !allSuccess(primaries) || !allSuccess(controls)) {
            return Verdict.notProven(NON_SUCCESS_STATUS);
        }

        // Không yêu cầu PRIMARY ≈ baseline (ca hidden-data: TRUE lộ thêm hàng → ≠ baseline nhưng vẫn SQLi).
        // Mỗi vai phải có cụm ổn định chiếm đa số (đại diện) — chịu được biến động một-lần của request
        // đầu (warm-up/CSRF/session), vốn rất thường gặp với target thật; vẫn sound vì đòi >1/2 tái lập.
        ResponseView pRep = majorityRepresentative(primaries);
        if (pRep == null) {
            return Verdict.notProven(PRIMARY_NOT_REPRODUCED);
        }
        ResponseView cRep = majorityRepresentative(controls);
        if (cRep == null) {
            return Verdict.notProven(CONTROL_NOT_REPRODUCED);
        }
        // Cụm TRUE vs cụm FALSE tách biệt (bằng chứng điều kiện boolean được DB đánh giá).
        if (!separated(pRep, cRep)) {
            return Verdict.notProven(CROSS_ROLE_TOO_SIMILAR);
        }
        // Injection phải đổi kết quả so với baseline ở ít nhất một vai: AND-based → TRUE≈baseline,
        // FALSE=rỗng(≠); OR-based → TRUE=tất cả(≠), FALSE≈baseline. Không đòi riêng CONTROL≠baseline
        // (quá chặt, loại nhầm OR-based). Khi TRUE/FALSE đã tách biệt thì ≥1 vai chắc chắn ≠ baseline.
        if (!separated(baseline, pRep) && !separated(baseline, cRep)) {
            return Verdict.notProven(CONTROL_LIKE_BASELINE);
        }

        return Verdict.proven(
                VulnType.SQLI,
                Technique.BOOLEAN,
                PROVEN,
                List.of("BOOLEAN_DIFFERENTIAL", "rounds=" + primaries.size()));
    }

    private static boolean readable(ResponseView v) {
        return v != null && v.readable();
    }

    private static boolean successClass(ResponseView v) {
        int status = v.statusCode();
        return status >= 200 && status < 400;
    }

    private static boolean allSuccess(List<ResponseView> views) {
        for (ResponseView v : views) {
            if (!successClass(v)) {
                return false;
            }
        }
        return true;
    }

    /** Mọi response là lỗi máy chủ (5xx) — vai "FALSE gây lỗi" của conditional-errors. */
    private static boolean allServerError(List<ResponseView> views) {
        for (ResponseView v : views) {
            if (v.statusCode() < 500) {
                return false;
            }
        }
        return !views.isEmpty();
    }

    /**
     * Đại diện của một vai: response mà quá nửa số view cùng vai tái lập (≥
     * {@link #WITHIN_ROLE_MIN_SIMILARITY}). null nếu không tồn tại cụm đa số ổn định (các view phân tán
     * → không tin cậy). Với 2 vòng, cần cả hai giống nhau; với n vòng, chịu được tối đa thiểu số lệch.
     */
    private static ResponseView majorityRepresentative(List<ResponseView> views) {
        int n = views.size();
        ResponseView best = null;
        int bestAgree = 0;
        for (ResponseView cand : views) {
            int agree = 0;
            for (ResponseView v : views) {
                if (Diff.ratio(cand.body(), v.body()) >= WITHIN_ROLE_MIN_SIMILARITY) {
                    agree++;
                }
            }
            if (agree > bestAgree) {
                bestAgree = agree;
                best = cand;
            }
        }
        return bestAgree * 2 > n ? best : null; // cụm phải chiếm quá nửa
    }

    private static boolean separated(ResponseView a, ResponseView b) {
        return Diff.ratio(a.body(), b.body()) <= CROSS_ROLE_MAX_SIMILARITY;
    }
}
