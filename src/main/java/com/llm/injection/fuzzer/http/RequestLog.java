package com.llm.injection.fuzzer.http;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Nhật ký request vòng đệm, bền luồng: mọi lần gửi qua
 * {@link BurpHttpExecutor} ghi một {@link RequestLogEntry} để tab Logger hiển thị.
 *
 * <p>Giới hạn {@code capacity} dòng gần nhất (tránh phình bộ nhớ khi fuzz lâu). Đọc/ghi đồng bộ; UI
 * lấy snapshot bất biến.</p>
 */
public final class RequestLog {

    private final int capacity;
    private final Deque<RequestLogEntry> entries;
    private final AtomicLong seq = new AtomicLong();

    public RequestLog() {
        this(2000);
    }

    public RequestLog(int capacity) {
        this.capacity = Math.max(1, capacity);
        this.entries = new ArrayDeque<>(Math.min(this.capacity, 256));
    }

    /** Ghi một dòng; trả về entry đã tạo (kèm seq). */
    public RequestLogEntry record(String method, String url, int status, long elapsedMs, String note) {
        RequestLogEntry e = new RequestLogEntry(seq.incrementAndGet(), System.currentTimeMillis(),
                method == null ? "" : method, url == null ? "" : url, status, Math.max(0L, elapsedMs),
                note == null ? "" : note);
        synchronized (entries) {
            if (entries.size() >= capacity) {
                entries.pollFirst();
            }
            entries.addLast(e);
        }
        return e;
    }

    /** Snapshot bất biến theo thứ tự ghi (cũ → mới). */
    public List<RequestLogEntry> snapshot() {
        synchronized (entries) {
            return List.copyOf(entries);
        }
    }

    /** {@code n} dòng gần nhất (mới nhất ở cuối). */
    public List<RequestLogEntry> recent(int n) {
        List<RequestLogEntry> all = snapshot();
        if (n >= all.size()) {
            return all;
        }
        return new ArrayList<>(all.subList(all.size() - n, all.size()));
    }

    public int size() {
        synchronized (entries) {
            return entries.size();
        }
    }

    public void clear() {
        synchronized (entries) {
            entries.clear();
        }
    }
}
