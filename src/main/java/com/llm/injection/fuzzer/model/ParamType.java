package com.llm.injection.fuzzer.model;

/**
 * Kiểu tham số suy ra (cột {@code param_type} của bảng signature).
 */
public enum ParamType {
    NUMERIC,
    STRING,
    QUOTED,
    IDENTIFIER,
    UNKNOWN
}
