package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.ArrayList;
import java.util.List;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle STACKED-QUERY cho SQLi (piggy-backed, sqlmap technique {@code S}) — tất định, không I/O.
 *
 * <p>Stacked query nối câu lệnh thứ hai qua {@code ;} (vd {@code 1; SELECT pg_sleep(5)--}). Câu đầu
 * chạy bình thường; câu thứ hai chỉ chạy nếu driver cho phép multi-statement (MSSQL, PostgreSQL thường
 * được; MySQL+PHP {@code mysqli_query} thì không). Bằng chứng tất định an toàn nhất = <b>trễ thời gian
 * của câu thứ hai</b>: nếu stacked chạy, một {@code ; sleep} sẽ làm response chậm hẳn.</p>
 *
 * <p>Vì cơ chế chứng minh là vi sai thời gian, oracle này <b>uỷ quyền {@link TimeBasedOracle}</b> trên
 * cùng leg (baseline/delay/control) — tái dùng nguyên các ngưỡng median/jitter đã kiểm chứng — rồi
 * <b>gắn nhãn lại</b> thành {@link Technique#STACKED} (trễ ở ngữ cảnh {@code ;}-stacked ⇒ câu thứ hai
 * đã thực thi ⇒ stacked được hỗ trợ). notProven thì giữ nguyên reasonCode {@code TIME_*} giải thích vì
 * sao. Oracle không đọc nội dung phá hủy — việc chặn {@code ;DROP/;INSERT} do {@code ScopeSafetyGuard}
 * + cổng "Block destructive" trong settings (trách nhiệm người dùng), không phải ở đây.</p>
 */
public final class StackedQueryOracle implements Oracle {

    /** Leg dùng chung nhãn với {@link TimeBasedOracle} (mapper dựng y như TIME). */
    public static final String LEG_BASELINE = TimeBasedOracle.LEG_BASELINE;
    public static final String LEG_DELAY = TimeBasedOracle.LEG_DELAY;
    public static final String LEG_CONTROL = TimeBasedOracle.LEG_CONTROL;

    public static final String PROVEN = "STACKED_SECOND_STATEMENT_EXECUTED";

    private final TimeBasedOracle time = new TimeBasedOracle();

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.STACKED;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        Verdict timeVerdict = time.judge(ctx);
        if (!timeVerdict.proven()) {
            return timeVerdict; // reasonCode TIME_* đã nêu rõ lý do; giữ nguyên để debug nhất quán
        }
        // Trễ trong ngữ cảnh ;-stacked ⇒ câu lệnh thứ hai đã thực thi ⇒ stacked queries được hỗ trợ.
        List<String> evidence = new ArrayList<>();
        evidence.add(PROVEN);
        evidence.addAll(timeVerdict.evidence()); // mang theo median/jitter của bằng chứng trễ
        return Verdict.proven(VulnType.SQLI, Technique.STACKED, PROVEN, evidence);
    }
}
