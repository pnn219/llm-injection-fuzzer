package com.llm.injection.fuzzer.model;

/**
 * Cờ bật/tắt memory·LLM·oracle cho chế độ chạy & ablation A1–A4. Bất biến.
 *
 * <p>A1 full = cả ba bật; A2 = tắt memory; A3 = tắt LLM (chỉ seed); A4 = tắt oracle (LLM tự phán).</p>
 */
public final class RunProfile {

    // Memory tách đọc/ghi riêng → đo linh hoạt: cold (read off) vẫn có thể write để tích dữ liệu; hoặc tắt
    // cả hai; hoặc frozen-memory (read on, write off).
    private final boolean memoryRead;
    private final boolean memoryWrite;
    private final boolean llmEnabled;
    private final boolean oracleEnabled;

    private RunProfile(boolean memoryRead, boolean memoryWrite, boolean llmEnabled, boolean oracleEnabled) {
        this.memoryRead = memoryRead;
        this.memoryWrite = memoryWrite;
        this.llmEnabled = llmEnabled;
        this.oracleEnabled = oracleEnabled;
    }

    public static RunProfile full() {
        return new RunProfile(true, true, true, true);
    }

    /** Tương thích cũ: 1 cờ memory = bật/tắt cả đọc lẫn ghi (ablation A1–A4). */
    public static RunProfile of(boolean memory, boolean llm, boolean oracle) {
        return new RunProfile(memory, memory, llm, oracle);
    }

    /** Tách riêng đọc/ghi memory (UI: cold = read off; có thể vẫn write để tích dữ liệu). */
    public static RunProfile of(boolean memoryRead, boolean memoryWrite, boolean llm, boolean oracle) {
        return new RunProfile(memoryRead, memoryWrite, llm, oracle);
    }

    public boolean memoryRead() {
        return memoryRead;
    }

    public boolean memoryWrite() {
        return memoryWrite;
    }

    /** Legacy tiện ích: còn đọc hoặc ghi. Ưu tiên dùng {@link #memoryRead()}/{@link #memoryWrite()}. */
    public boolean memoryEnabled() {
        return memoryRead || memoryWrite;
    }

    public boolean llmEnabled() {
        return llmEnabled;
    }

    public boolean oracleEnabled() {
        return oracleEnabled;
    }
}
