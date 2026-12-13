package com.llm.injection.fuzzer.core.controller;

import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Trần cứng bọc toàn vòng lặp — <b>luôn thắng mọi quyết định LLM</b>. Giám sát
 * {@code max_requests}, {@code max_tokens}, {@code max_time}, và ngưỡng <b>no-progress</b> (số bước
 * liên tiếp không tiến triển — khác {@code N} re-prompt).
 *
 * <p>Tất định, clock tiêm vào để test. Token lấy từ {@link TokenAccountant}. Khi {@link #ceilingHit()}
 * có giá trị, controller phải dừng bất kể LLM muốn gì.</p>
 */
public final class BudgetGuard {

    /** Cấu hình trần. 0/âm nghĩa là không giới hạn chiều đó. */
    public static final class Limits {
        private final int maxRequests;
        private final long maxTokens;
        private final long maxTimeMs;
        private final int maxNoProgressSteps;

        public Limits(int maxRequests, long maxTokens, long maxTimeMs, int maxNoProgressSteps) {
            this.maxRequests = maxRequests;
            this.maxTokens = maxTokens;
            this.maxTimeMs = maxTimeMs;
            this.maxNoProgressSteps = maxNoProgressSteps;
        }

        public int maxRequests() {
            return maxRequests;
        }

        public long maxTokens() {
            return maxTokens;
        }

        public long maxTimeMs() {
            return maxTimeMs;
        }

        public int maxNoProgressSteps() {
            return maxNoProgressSteps;
        }
    }

    public static final String REASON_REQUESTS = "MAX_REQUESTS";
    public static final String REASON_TOKENS = "MAX_TOKENS";
    public static final String REASON_TIME = "MAX_TIME";
    public static final String REASON_NO_PROGRESS = "MAX_NO_PROGRESS";

    private final Limits limits;
    private final TokenAccountant tokens;
    private final LongSupplier clockMs;
    private long startMs; // mốc tính time; reset khi nâng budget (cấp lại cửa sổ thời gian tươi)
    private long pausedMs; // tổng thời gian đã tạm dừng — trừ khỏi elapsed (pause không tính vào trần time)

    private int requests;
    private int noProgressSteps;
    private int bonusRequests;  // trần request nâng runtime ("Increase budget & continue")
    private long bonusTokens;   // trần token nâng runtime
    private long bonusTimeMs;   // trần time nâng runtime

    public BudgetGuard(Limits limits, TokenAccountant tokens, LongSupplier clockMs) {
        this.limits = Objects.requireNonNull(limits, "limits");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.clockMs = Objects.requireNonNull(clockMs, "clockMs");
        this.startMs = clockMs.getAsLong();
    }

    public static BudgetGuard systemClock(Limits limits, TokenAccountant tokens) {
        return new BudgetGuard(limits, tokens, System::currentTimeMillis);
    }

    /** Ghi {@code n} request đã gửi. */
    public void noteRequests(int n) {
        if (n < 0) {
            throw new IllegalArgumentException("n must be >= 0");
        }
        requests += n;
    }

    /** Một bước có tiến triển → reset đếm no-progress. */
    public void noteProgress() {
        noProgressSteps = 0;
    }

    /** Một bước không tiến triển → tăng đếm no-progress. */
    public void noteNoProgress() {
        noProgressSteps++;
    }

    public int requestsUsed() {
        return requests;
    }

    /** Trần số request hiệu lực (gồm phần nâng runtime; 0 = không giới hạn). */
    public int maxRequests() {
        return limits.maxRequests > 0 ? limits.maxRequests + bonusRequests : 0;
    }

    /** Số request còn lại (−1 nếu không giới hạn). */
    public int requestsRemaining() {
        return limits.maxRequests > 0 ? Math.max(0, maxRequests() - requests) : -1;
    }

    /**
     * Nâng budget runtime ("Increase budget & continue") trên mọi chiều có giới hạn: request + token +
     * time, và reset đếm no-progress → task chạy tiếp thay vì chạm trần ngay. Chiều nào không giới hạn
     * (limit=0) thì bỏ qua.
     *
     * <p>Thời gian: nâng trần ({@code bonusTimeMs}) chứ không reset mốc đếm — "Time" hiển thị là đồng hồ
     * chạy thực tích luỹ (không bao giờ reset: UX progress "never reset", wxStopWatch). Thời gian đứng chờ
     * user quyết (budget-wait) đã được loại khỏi elapsed qua {@link #notePaused} nên không cần cấp cửa sổ mới.</p>
     */
    public void raiseBudget(int extraRequests, long extraTokens, long extraTimeMs) {
        if (extraRequests > 0 && limits.maxRequests > 0) {
            bonusRequests += extraRequests;
        }
        if (extraTokens > 0 && limits.maxTokens > 0) {
            bonusTokens += extraTokens;
        }
        if (extraTimeMs > 0 && limits.maxTimeMs > 0) {
            bonusTimeMs += extraTimeMs; // nâng ngưỡng time; elapsed vẫn chạy tiếp tích luỹ
        }
        noProgressSteps = 0;
    }

    /** Trần token hiệu lực (gồm phần nâng runtime; 0 = không giới hạn). */
    public long maxTokens() {
        return limits.maxTokens > 0 ? limits.maxTokens + bonusTokens : 0;
    }

    /** Trần time hiệu lực (ms; gồm phần nâng runtime; 0 = không giới hạn). */
    public long maxTimeMs() {
        return limits.maxTimeMs > 0 ? limits.maxTimeMs + bonusTimeMs : 0;
    }

    public long tokensUsed() {
        return tokens.total();
    }

    /**
     * Thời gian chạy thực = tổng wall-clock trừ thời gian đã tạm dừng. Pause không được tính vào elapsed
     * (hiển thị UI) lẫn trần {@code max_time} — tạm dừng 1 giờ rồi chạy tiếp không làm chạm trần thời gian.
     */
    public long elapsedMs() {
        return Math.max(0, clockMs.getAsLong() - startMs - pausedMs);
    }

    /** Controller báo task vừa đứng chờ (pause) {@code ms} mili-giây → trừ khỏi elapsed. */
    public void notePaused(long ms) {
        if (ms > 0) {
            pausedMs += ms;
        }
    }

    public int noProgressSteps() {
        return noProgressSteps;
    }

    /** Trần nào bị chạm (nếu có) — controller dừng ngay khi có giá trị. */
    public Optional<String> ceilingHit() {
        if (limits.maxRequests > 0 && requests >= maxRequests()) {
            return Optional.of(REASON_REQUESTS);
        }
        if (limits.maxTokens > 0 && tokens.total() >= maxTokens()) {
            return Optional.of(REASON_TOKENS);
        }
        if (limits.maxTimeMs > 0 && elapsedMs() >= maxTimeMs()) {
            return Optional.of(REASON_TIME);
        }
        if (limits.maxNoProgressSteps > 0 && noProgressSteps >= limits.maxNoProgressSteps) {
            return Optional.of(REASON_NO_PROGRESS);
        }
        return Optional.empty();
    }

    public boolean exhausted() {
        return ceilingHit().isPresent();
    }
}
