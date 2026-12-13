package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.Locale;

/**
 * Danh sách chữ ký lỗi SQL "chặt" để chứng minh response thực sự chứa lỗi DBMS.
 *
 * <p>Lý do (chống dương tính giả): từ điển lỗi chung chung ("error", "invalid",
 * "not found"...) khớp hầu hết trang 400/404/500 bình thường, nên không bao giờ
 * được dùng để kết luận có lỗi SQL. Oracle ERROR chỉ dựa trên danh sách chặt này.</p>
 *
 * <p>Port nguyên văn từ code cũ ({@code engine/sqli/SqlErrorSignatures}) — thuần, không
 * phụ thuộc gì, chỉ đổi package sang {@code core/oracle/sqli}.</p>
 */
public final class SqlErrorSignatures {

    /** Chuỗi con (lowercase) chỉ xuất hiện trong output lỗi DBMS thật. */
    public static final String[] STRICT_SIGNATURES = {
            // MySQL / MariaDB
            "you have an error in your sql syntax",
            "warning: mysql",
            "mysql_fetch",
            "mysqli_sql_exception",
            "supplied argument is not a valid mysql",
            "mysqlclient.",
            "xpath syntax error",   // extractvalue()/updatexml() error-based (MySQL/MariaDB): "XPATH syntax error: '~...'"
            // PostgreSQL
            "supplied argument is not a valid postgresql",
            "unterminated quoted string at or near",
            "unterminated string literal",  // lab visible-error: "Unterminated string literal started at position"
            "syntax error at or near",
            "invalid input syntax for",   // lỗi CAST đặc trưng PG (lab visible-error): "invalid input syntax for type integer"
            "pg_query()",
            "postgresql query failed",
            "org.postgresql.util.psqlexception",
            "npgsql.",
            // Microsoft SQL Server / ODBC / OLE DB / ADO
            "unclosed quotation mark after the character string",
            "incorrect syntax near",
            "80040e14",
            "sqlserver jdbc driver",
            "odbc sql server driver",
            "microsoft ole db provider for sql server",
            "microsoft ole db provider for odbc drivers",
            "adodb.field",
            "adodb.command",
            // Oracle
            "quoted string not properly terminated",
            "ora-009",
            "ora-01756",
            "ora-01722",
            "ora-06512",
            "ora-12154",
            "oci_execute",
            // SQLite
            "sqlite_exception",
            "sqlite3::query",
            "sqlite3.operationalerror",
            "sqlite_error",
            "sequelizedatabaseerror",
            // Driver exception class names (Java / .NET)
            "java.sql.sqlexception",
            "sqlclient.sqlexception",
            // Other engines (generic sqlstate is LOW_CONFIDENCE, not here)
            "jet database engine",
            "access database engine",
            "syntax error in query expression",
            "data type mismatch in criteria expression",
            "[dm_query_e_syntax]",
            "has occurred in the vicinity of:"
    };

    private SqlErrorSignatures() {
    }

    /** true chỉ khi body chứa một chữ ký lỗi DBMS mạnh. */
    public static boolean contains(String responseBody) {
        return firstMatch(responseBody) != null;
    }

    /** Chữ ký chặt khớp đầu tiên, hoặc null nếu không có. */
    public static String firstMatch(String responseBody) {
        if (responseBody == null || responseBody.isEmpty()) {
            return null;
        }
        String lower = responseBody.toLowerCase(Locale.ROOT);
        for (String signature : STRICT_SIGNATURES) {
            if (lower.contains(signature)) {
                return signature;
            }
        }
        return null;
    }

    /**
     * DBMS suy ra từ chữ ký lỗi khớp (fingerprint kiểu sqlmap — error-based là nguồn tin cậy nhất). Trả
     * tên DBMS lowercase ({@code mysql|postgresql|mssql|oracle|sqlite}) hoặc "" nếu không đủ cơ sở. Thuần.
     */
    public static String dbmsHint(String responseBody) {
        String sig = firstMatch(responseBody);
        if (sig == null) {
            return "";
        }
        if (sig.contains("mysql") || sig.equals("you have an error in your sql syntax")
                || sig.equals("xpath syntax error")) {
            return "mysql";
        }
        if (sig.contains("postgre") || sig.contains("pg_") || sig.contains("npgsql")
                || sig.equals("unterminated string literal") || sig.equals("syntax error at or near")
                || sig.equals("unterminated quoted string at or near")
                || sig.equals("invalid input syntax for")) {
            return "postgresql";
        }
        if (sig.startsWith("ora-") || sig.contains("oci_")
                || sig.equals("quoted string not properly terminated")) {
            return "oracle";
        }
        if (sig.contains("sql server") || sig.contains("ole db") || sig.contains("odbc")
                || sig.equals("unclosed quotation mark after the character string")
                || sig.equals("incorrect syntax near") || sig.equals("80040e14")
                || sig.contains("adodb")) {
            return "mssql";
        }
        if (sig.contains("sqlite")) {
            return "sqlite";
        }
        return "";
    }
}
