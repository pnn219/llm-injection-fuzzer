package com.llm.injection.fuzzer.model;

/**
 * Ảnh chụp bất biến của một response — DTO dùng chung cho oracle (đầu vào chấm) và memory
 * (nguồn tính {@link ResponseFingerprint}).
 *
 * <p>Không giữ đối tượng Montoya/mạng nào và không I/O — nhờ vậy oracle test được headless.
 * Đặt ở {@code model/} (tầng thấp) để cả {@code core/oracle} lẫn
 * {@code memory} dùng mà không đảo phụ thuộc.</p>
 */
public final class ResponseView {

    private static final ResponseView UNREADABLE = new ResponseView(false, -1, -1, 0L, "", "");

    private final boolean readable;
    private final int statusCode;
    private final int length;
    private final long elapsedMs;
    private final String contentType;
    private final String body;

    private ResponseView(boolean readable, int statusCode, int length, long elapsedMs,
            String contentType, String body) {
        this.readable = readable;
        this.statusCode = statusCode;
        this.length = length;
        this.elapsedMs = elapsedMs;
        this.contentType = contentType == null ? "" : contentType;
        this.body = body == null ? "" : body;
    }

    /** Response không đọc được (timeout / lỗi mạng / bị huỷ). */
    public static ResponseView unreadable() {
        return UNREADABLE;
    }

    /** Dạng gọn không cần content-type (oracle in-band chỉ cần status/length/time/body). */
    public static ResponseView readable(int statusCode, int length, long elapsedMs, String body) {
        return readable(statusCode, length, elapsedMs, "", body);
    }

    public static ResponseView readable(int statusCode, int length, long elapsedMs,
            String contentType, String body) {
        if (statusCode < 0) {
            throw new IllegalArgumentException("readable statusCode must be >= 0");
        }
        if (length < 0) {
            throw new IllegalArgumentException("readable length must be >= 0");
        }
        if (elapsedMs < 0L) {
            throw new IllegalArgumentException("readable elapsedMs must be >= 0");
        }
        return new ResponseView(true, statusCode, length, elapsedMs, contentType, body);
    }

    public boolean readable() {
        return readable;
    }

    public int statusCode() {
        return statusCode;
    }

    public int length() {
        return length;
    }

    public long elapsedMs() {
        return elapsedMs;
    }

    /** Content-type đã chuẩn hóa thô (rỗng nếu không rõ); dùng cho {@link ResponseFingerprint}. */
    public String contentType() {
        return contentType;
    }

    public String body() {
        return body;
    }
}
