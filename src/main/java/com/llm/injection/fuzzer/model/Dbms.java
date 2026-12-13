package com.llm.injection.fuzzer.model;

/**
 * Hệ quản trị CSDL suy ra từ tín hiệu lỗi/probe.
 *
 * <p>Dùng chung cho finding ({@code dbms}), memory feature-match và định hình payload theo DBMS ở
 * pha Adapt (doc dòng 123/126/202). {@code UNKNOWN} khi chưa đủ cơ sở.</p>
 */
public enum Dbms {
    MYSQL,
    POSTGRESQL,
    MSSQL,
    ORACLE,
    SQLITE,
    UNKNOWN
}
