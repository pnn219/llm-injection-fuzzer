package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle TIME-based cho SQLi — tất định, không I/O.
 *
 * <p>Port từ {@code engine/sqli/oracle/TimeOracle} cũ. Chấm ba chuỗi mẫu thời gian lặp lại của một
 * cặp DELAY/CONTROL tin cậy — baseline, delay (PRIMARY), control — lấy từ {@code elapsedMs()} của
 * các response ở từng leg. Chốt TIME chỉ khi có vi sai median/jitter bền vững:</p>
 * <ul>
 *   <li>mỗi chuỗi ≥ {@link #MIN_USABLE_SAMPLES} mẫu dùng được (không một-phát);</li>
 *   <li>baseline không chậm bất thường tuyệt đối ({@link #BASELINE_MAX_ABSOLUTE_MS}) dù ổn định;</li>
 *   <li>baseline/delay/control mỗi chuỗi ổn định nội bộ (jitter có chặn);</li>
 *   <li>median delay chậm hơn cả baseline lẫn control theo ngưỡng tách;</li>
 *   <li>median control bám baseline (dung sai theo jitter) — endpoint chậm đều hoặc control chậm
 *       không bao giờ chốt TIME.</li>
 * </ul>
 *
 * <p>Ngưỡng là hằng số chứng minh tất định bảo thủ, chỉnh cho cặp SLEEP ~5s tin cậy; không phải số
 * đo độ chính xác. Tính nhất quán leg, giải cặp tin cậy, ngân sách, gián đoạn do controller lo
 * trước khi mẫu tới oracle.</p>
 */
public final class TimeBasedOracle implements Oracle {

    /** Label các leg trong {@link OracleContext}. */
    public static final String LEG_BASELINE = "baseline";
    public static final String LEG_DELAY = "delay";
    public static final String LEG_CONTROL = "control";

    public static final int MIN_USABLE_SAMPLES = 2;

    public static final long DELAY_VS_BASELINE_MIN_MS = 2800L;
    public static final long DELAY_VS_CONTROL_MIN_MS = 2200L;
    public static final long CONTROL_VS_BASELINE_MAX_MS = 1200L;
    public static final long MAX_BASELINE_JITTER_MS = 1500L;
    public static final long MAX_DELAY_JITTER_MS = 1500L;
    public static final long MAX_CONTROL_JITTER_MS = 1500L;
    public static final long BASELINE_MAX_ABSOLUTE_MS = 2000L;
    public static final long JITTER_CONTROL_FACTOR = 3L;

    public static final String PROVEN = "TIME_PAIR_REPRODUCED";
    public static final String INCOMPLETE_BASELINE = "TIME_INCOMPLETE_BASELINE_SERIES";
    public static final String INCOMPLETE_DELAY = "TIME_INCOMPLETE_DELAY_SERIES";
    public static final String INCOMPLETE_CONTROL = "TIME_INCOMPLETE_CONTROL_SERIES";
    public static final String BASELINE_ALREADY_SLOW = "TIME_BASELINE_ALREADY_SLOW";
    public static final String BASELINE_TOO_NOISY = "TIME_BASELINE_TOO_NOISY";
    public static final String DELAY_TOO_NOISY = "TIME_DELAY_TOO_NOISY";
    public static final String CONTROL_TOO_NOISY = "TIME_CONTROL_TOO_NOISY";
    public static final String DELAY_NOT_SLOWER_THAN_BASELINE = "TIME_DELAY_NOT_SLOWER_THAN_BASELINE";
    public static final String DELAY_NOT_SLOWER_THAN_CONTROL = "TIME_DELAY_NOT_SLOWER_THAN_CONTROL";
    public static final String CONTROL_NOT_BASELINE_LIKE = "TIME_CONTROL_NOT_BASELINE_LIKE";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.TIME;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        List<Long> baselineSamples = samples(ctx.responses(LEG_BASELINE));
        List<Long> delaySamples = samples(ctx.responses(LEG_DELAY));
        List<Long> controlSamples = samples(ctx.responses(LEG_CONTROL));

        if (!hasMinimumSamples(baselineSamples)) {
            return Verdict.notProven(INCOMPLETE_BASELINE);
        }
        if (!hasMinimumSamples(delaySamples)) {
            return Verdict.notProven(INCOMPLETE_DELAY);
        }
        if (!hasMinimumSamples(controlSamples)) {
            return Verdict.notProven(INCOMPLETE_CONTROL);
        }

        long baselineMedian = median(baselineSamples);
        long delayMedian = median(delaySamples);
        long controlMedian = median(controlSamples);
        long baselineJitter = jitter(baselineSamples);
        long delayJitter = jitter(delaySamples);
        long controlJitter = jitter(controlSamples);

        if (baselineJitter > MAX_BASELINE_JITTER_MS) {
            return Verdict.notProven(BASELINE_TOO_NOISY);
        }
        if (baselineMedian >= BASELINE_MAX_ABSOLUTE_MS) {
            return Verdict.notProven(BASELINE_ALREADY_SLOW);
        }
        if (delayJitter > MAX_DELAY_JITTER_MS) {
            return Verdict.notProven(DELAY_TOO_NOISY);
        }
        if (controlJitter > MAX_CONTROL_JITTER_MS) {
            return Verdict.notProven(CONTROL_TOO_NOISY);
        }

        if (delayMedian - baselineMedian < DELAY_VS_BASELINE_MIN_MS) {
            return Verdict.notProven(DELAY_NOT_SLOWER_THAN_BASELINE);
        }
        if (delayMedian - controlMedian < DELAY_VS_CONTROL_MIN_MS) {
            return Verdict.notProven(DELAY_NOT_SLOWER_THAN_CONTROL);
        }
        long controlTolerance = Math.max(CONTROL_VS_BASELINE_MAX_MS, JITTER_CONTROL_FACTOR * baselineJitter);
        if (Math.abs(controlMedian - baselineMedian) > controlTolerance) {
            return Verdict.notProven(CONTROL_NOT_BASELINE_LIKE);
        }

        return Verdict.proven(
                VulnType.SQLI,
                Technique.TIME,
                PROVEN,
                List.of("TIME_DIFFERENTIAL",
                        "baselineMedianMs=" + baselineMedian,
                        "delayMedianMs=" + delayMedian,
                        "controlMedianMs=" + controlMedian));
    }

    /** Lấy mẫu ms từ các response đọc được (bỏ unreadable — đúng hợp đồng oracle cũ). */
    private static List<Long> samples(List<ResponseView> views) {
        List<Long> out = new ArrayList<>();
        for (ResponseView v : views) {
            if (v != null && v.readable()) {
                out.add(v.elapsedMs());
            }
        }
        return out;
    }

    private static boolean hasMinimumSamples(List<Long> samples) {
        if (samples.size() < MIN_USABLE_SAMPLES) {
            return false;
        }
        for (Long sample : samples) {
            if (sample == null || sample < 0L) {
                return false;
            }
        }
        return true;
    }

    private static long median(List<Long> samples) {
        List<Long> sorted = new ArrayList<>(samples);
        Collections.sort(sorted);
        int mid = sorted.size() / 2;
        if (sorted.size() % 2 == 0) {
            return (sorted.get(mid - 1) + sorted.get(mid)) / 2L;
        }
        return sorted.get(mid);
    }

    private static long jitter(List<Long> samples) {
        return Math.max(0L, Collections.max(samples) - Collections.min(samples));
    }
}
