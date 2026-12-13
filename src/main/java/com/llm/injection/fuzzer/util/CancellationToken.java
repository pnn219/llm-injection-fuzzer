package com.llm.injection.fuzzer.util;

/**
 * Cờ hủy giữa chừng. Dùng cho pause/finish/lỗi; tool
 * và dispatcher kiểm giữa các bước. An toàn luồng ({@code volatile}).
 */
public final class CancellationToken {

    private volatile boolean cancelled;

    public static CancellationToken create() {
        return new CancellationToken();
    }

    public void cancel() {
        cancelled = true;
    }

    public boolean isCancelled() {
        return cancelled;
    }
}
