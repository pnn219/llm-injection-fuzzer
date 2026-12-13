package com.llm.injection.fuzzer.model;

import java.util.List;

/**
 * Bằng chứng tái lập của một finding (cột {@code evidence}).
 *
 * <p>Bất biến. Controller dựng Evidence từ {@code Verdict} của oracle: {@code reasonCode} (mã máy-đọc)
 * + {@code signals} (các mẩu bằng chứng, vd {@code SQL_ERROR_DIFFERENTIAL}, {@code signature=...}).
 * Đây là DTO ở tầng model để export/memory dùng, không phụ thuộc {@code core/oracle}.</p>
 */
public final class Evidence {

    private final String reasonCode;
    private final List<String> signals;

    private Evidence(String reasonCode, List<String> signals) {
        this.reasonCode = requireNonBlank(reasonCode);
        this.signals = List.copyOf(signals);
    }

    public static Evidence of(String reasonCode, List<String> signals) {
        return new Evidence(reasonCode, signals);
    }

    public String reasonCode() {
        return reasonCode;
    }

    public List<String> signals() {
        return signals;
    }

    private static String requireNonBlank(String value) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("reasonCode must be non-empty");
        }
        return value;
    }
}
