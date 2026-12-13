package com.llm.injection.fuzzer.http;

/**
 * Một dòng nhật ký request cho UI Logger. Bất biến, chỉ dữ liệu.
 *
 * @param seq       số thứ tự tăng dần (ổn định để hiển thị/sort)
 * @param epochMs   thời điểm ghi
 * @param method    HTTP method
 * @param url       URL đích
 * @param status    HTTP status (0 nếu không đọc được)
 * @param elapsedMs thời gian phản hồi (ms)
 * @param note      ghi chú ngắn (leg/pha/tag), có thể rỗng
 */
public record RequestLogEntry(long seq, long epochMs, String method, String url, int status,
        long elapsedMs, String note) {
}
