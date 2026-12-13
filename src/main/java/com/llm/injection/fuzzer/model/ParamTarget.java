package com.llm.injection.fuzzer.model;

import java.util.Objects;

/**
 * Tham số mục tiêu của một task fuzz — phần định danh vị trí của context signature
 * (host + path + method + param_name + param_loc + param_type).
 *
 * <p>Bất biến, không I/O. {@code originalValue} là giá trị gốc của tham số (rỗng nếu không rõ),
 * dùng để phân loại context (numeric/string…) và dựng payload.</p>
 */
public final class ParamTarget {

    private final String host;
    private final String path;
    private final String method;
    private final String paramName;
    private final ParamLocation location;
    private final ParamType paramType;
    private final String originalValue;

    private ParamTarget(String host, String path, String method, String paramName,
            ParamLocation location, ParamType paramType, String originalValue) {
        this.host = requireNonBlank(host, "host");
        this.path = requireNonBlank(path, "path");
        this.method = requireNonBlank(method, "method");
        this.paramName = requireNonBlank(paramName, "paramName");
        this.location = Objects.requireNonNull(location, "location");
        this.paramType = Objects.requireNonNull(paramType, "paramType");
        this.originalValue = originalValue == null ? "" : originalValue;
    }

    public static ParamTarget of(String host, String path, String method, String paramName,
            ParamLocation location, ParamType paramType, String originalValue) {
        return new ParamTarget(host, path, method, paramName, location, paramType, originalValue);
    }

    public String host() {
        return host;
    }

    public String path() {
        return path;
    }

    public String method() {
        return method;
    }

    public String paramName() {
        return paramName;
    }

    public ParamLocation location() {
        return location;
    }

    public ParamType paramType() {
        return paramType;
    }

    public String originalValue() {
        return originalValue;
    }

    private static String requireNonBlank(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(name + " must be non-empty");
        }
        return value;
    }
}
