package com.llm.injection.fuzzer.core.controller;

/**
 * Cộng dồn token tiêu thụ từ {@code LlmClient}. Nguồn cho trần {@code max_tokens} của
 * {@link BudgetGuard}.
 *
 * <p>Không đồng bộ hóa phức tạp: một task chạy trên một luồng điều phối. Giá trị không âm.</p>
 */
public final class TokenAccountant {

    private long total;
    private int calls; // số lần gọi LLM — đếm mỗi client.complete()

    /** Cộng {@code tokens} (≥0) vào tổng. */
    public void add(long tokens) {
        if (tokens < 0) {
            throw new IllegalArgumentException("tokens must be >= 0");
        }
        total += tokens;
    }

    public long total() {
        return total;
    }

    /** Đếm 1 lượt gọi LLM (gồm cả re-prompt). */
    public void recordCall() {
        calls++;
    }

    /** Tổng số lần gọi LLM trong task. */
    public int calls() {
        return calls;
    }

    public void reset() {
        total = 0L;
        calls = 0;
    }
}
