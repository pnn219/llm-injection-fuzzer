package com.llm.injection.fuzzer.model;

/**
 * Vị trí tham số bị fuzz (cột {@code param_loc} của bảng signature).
 */
public enum ParamLocation {
    QUERY,
    BODY,
    COOKIE,
    HEADER,
    JSON,
    MULTIPART
}
