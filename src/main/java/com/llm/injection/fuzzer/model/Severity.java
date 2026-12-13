package com.llm.injection.fuzzer.model;

/**
 * Mức nghiêm trọng của finding. Dùng để sắp ưu tiên/hiển thị,
 * không phải căn cứ chốt lỗ hổng (oracle mới chốt).
 */
public enum Severity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}
