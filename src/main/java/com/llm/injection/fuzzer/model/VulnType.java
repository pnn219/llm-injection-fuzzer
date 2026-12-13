package com.llm.injection.fuzzer.model;

/**
 * Loại lỗ hổng mà một finding/oracle nói tới.
 *
 * <p>Bản này build <b>SQLi-only</b>. Đặt {@code VulnType} ở {@code model/} để {@code OracleRegistry}
 * mở rộng XSS/cmdi/SSTI về sau mà không cần đảo phụ thuộc.</p>
 */
public enum VulnType {
    SQLI
}
