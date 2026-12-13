package com.llm.injection.fuzzer.config;

import com.llm.injection.fuzzer.core.controller.BudgetGuard;
import com.llm.injection.fuzzer.core.llm.provider.LlmProviderConfig;

/**
 * Cấu hình extension: trần mặc định, R/K/N, provider/model,
 * cờ safety, cửa sổ OOB. Bất biến; {@link #defaults()} cho giá trị chốt.
 */
public final class ExtensionConfig {

    private final BudgetGuard.Limits budgetLimits;
    private final int confirmRepeats;   // R
    private final int maxAdaptSteps;    // K
    private final int maxReprompts;     // N
    private final boolean blockDestructive;
    private final long oobPollWindowMs;
    private final long oobPollIntervalMs;
    private final int maxConcurrency;
    private final boolean autoSkipKnown;
    private final LlmProviderConfig providerConfig; // nullable tới khi user cấu hình

    private ExtensionConfig(Builder b) {
        this.budgetLimits = b.budgetLimits;
        this.confirmRepeats = b.confirmRepeats;
        this.maxAdaptSteps = b.maxAdaptSteps;
        this.maxReprompts = b.maxReprompts;
        this.blockDestructive = b.blockDestructive;
        this.oobPollWindowMs = b.oobPollWindowMs;
        this.oobPollIntervalMs = b.oobPollIntervalMs;
        this.maxConcurrency = b.maxConcurrency;
        this.autoSkipKnown = b.autoSkipKnown;
        this.providerConfig = b.providerConfig;
    }

    /** Mặc định chốt: R=5/K=10/N=2, block destructive bật, OOB 45s/2s, trần 1000 req / 40 phút / 2 triệu token. */
    public static ExtensionConfig defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public BudgetGuard.Limits budgetLimits() {
        return budgetLimits;
    }

    public int confirmRepeats() {
        return confirmRepeats;
    }

    public int maxAdaptSteps() {
        return maxAdaptSteps;
    }

    public int maxReprompts() {
        return maxReprompts;
    }

    public boolean blockDestructive() {
        return blockDestructive;
    }

    public long oobPollWindowMs() {
        return oobPollWindowMs;
    }

    public long oobPollIntervalMs() {
        return oobPollIntervalMs;
    }

    /** Số request đồng thời tối đa ở pha Probe (ParallelDispatcher). */
    public int maxConcurrency() {
        return maxConcurrency;
    }

    /** Bỏ qua mục tiêu đã biết (recall trúng) → không quét lại, trả finding cũ. */
    public boolean autoSkipKnown() {
        return autoSkipKnown;
    }

    /** null nếu user chưa cấu hình provider. */
    public LlmProviderConfig providerConfig() {
        return providerConfig;
    }

    public static final class Builder {
        // Trần mặc định = cấu hình thực nghiệm: 1000 request, 2 triệu token, 40 phút, 20 bước không tiến triển.
        private BudgetGuard.Limits budgetLimits = new BudgetGuard.Limits(1000, 2_000_000, 40L * 60_000L, 20);
        private int confirmRepeats = 5;
        // K=10 (trước 6/3): kỹ thuật cần lặp có quan sát (UNION: binary-search số cột + chiếu marker + dò
        // cột-text ≈10 bước; log round-2 cho thấy K=6 chật, agent hội tụ đúng nhưng hết bước trước khi project).
        // Chỉ nới số bước (budget), không hint/forced. Vẫn bị chặn bởi max_requests + no-progress nên không tràn.
        private int maxAdaptSteps = 10;
        private int maxReprompts = 2;
        private boolean blockDestructive = true;
        private long oobPollWindowMs = 45_000L; // callback XXE/DNS/egress có thể chậm/biến thiên → nới 30s→45s
        private long oobPollIntervalMs = 2_000L;
        private int maxConcurrency = 8;
        private boolean autoSkipKnown = false;
        private LlmProviderConfig providerConfig;

        public Builder budgetLimits(BudgetGuard.Limits l) {
            this.budgetLimits = l;
            return this;
        }

        public Builder confirmRepeats(int r) {
            this.confirmRepeats = r;
            return this;
        }

        public Builder maxAdaptSteps(int k) {
            this.maxAdaptSteps = k;
            return this;
        }

        public Builder maxReprompts(int n) {
            this.maxReprompts = n;
            return this;
        }

        public Builder blockDestructive(boolean b) {
            this.blockDestructive = b;
            return this;
        }

        public Builder oobPollWindowMs(long ms) {
            this.oobPollWindowMs = ms;
            return this;
        }

        public Builder oobPollIntervalMs(long ms) {
            this.oobPollIntervalMs = ms;
            return this;
        }

        public Builder maxConcurrency(int n) {
            this.maxConcurrency = n;
            return this;
        }

        public Builder autoSkipKnown(boolean b) {
            this.autoSkipKnown = b;
            return this;
        }

        public Builder providerConfig(LlmProviderConfig c) {
            this.providerConfig = c;
            return this;
        }

        public ExtensionConfig build() {
            return new ExtensionConfig(this);
        }
    }
}
