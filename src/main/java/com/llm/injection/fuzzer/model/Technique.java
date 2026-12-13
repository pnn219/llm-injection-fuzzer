package com.llm.injection.fuzzer.model;

/**
 * Kỹ thuật SQLi mà một oracle chứng minh / một finding ghi nhận.
 *
 * <p>Tương ứng nhóm lớp {@code core/oracle/sqli/*}: Error / Boolean / Time / Union /
 * OutOfBand. Đặt ở {@code model/} (taxonomy dùng chung oracle + finding + memory) để tránh vòng
 * phụ thuộc với {@code core/oracle}.</p>
 */
public enum Technique {
    ERROR,
    BOOLEAN,
    TIME,
    UNION,
    /**
     * Inline query (sqlmap technique {@code Q}): nhúng subquery {@code (SELECT ...)} vào vị trí một giá trị
     * được trang phản xạ → kết quả hiện ngay trong output bình thường. Như UNION nhưng không cần khớp số cột.
     */
    INLINE,
    /**
     * Stacked queries (piggy-backed, sqlmap technique {@code S}): nối câu lệnh thứ 2 qua {@code ;}
     * (vd {@code 1; SELECT pg_sleep(5)--}). Chốt bằng trễ thời gian của câu thứ 2 ⟺ driver cho phép
     * multi-statement. Payload phá hủy (;DROP/;INSERT) phải qua cổng "Block destructive" trong settings.
     */
    STACKED,
    OOB,
    /** SQLi bỏ qua xác thực (login bypass): payload ở form login khiến đăng nhập thành công. */
    AUTH;

    /**
     * Lớp kỹ thuật tiêm để báo cáo (bám taxonomy sqlmap/OWASP {@code BEUSTQ}). AUTH không phải một lớp
     * tiêm riêng: payload bypass ({@code ' OR 1=1-- -}) thực chất là <b>boolean-based</b> áp ở ngữ cảnh
     * login — nên ở báo cáo nó quy về {@code boolean}; phần "bỏ qua xác thực" là tác động, tách qua
     * {@link #impact()}. Oracle/routing nội bộ vẫn giữ {@code AUTH} (oracle login-success chuyên biệt).
     */
    public String injectionClass() {
        return this == AUTH ? "boolean" : name().toLowerCase(java.util.Locale.ROOT);
    }

    /** Tác động nổi bật, không phải lớp kỹ thuật. Chỉ AUTH có impact riêng; còn lại {@code null}. */
    public String impact() {
        return this == AUTH ? "authentication bypass" : null;
    }

    /**
     * Nhãn kỹ thuật cho tiêu đề finding/báo cáo, vd {@code "error-based"} hay
     * {@code "boolean-based (authentication bypass)"}. Dùng cho UI + HTML report (cột CSV thô vẫn giữ
     * tên enum để truy vết nội bộ).
     */
    public String findingLabel() {
        String base = injectionClass() + "-based";
        String imp = impact();
        return imp == null ? base : base + " (" + imp + ")";
    }

    /**
     * Nhãn ngắn gọn dùng cho chip chọn (New Task) + filter/bảng (Memory) — nguồn tên duy nhất để 2 nơi
     * không lệch nhau. Khác {@link #findingLabel()} (dùng cho OUTPUT/báo cáo, AUTH quy về boolean): ở đây
     * là register "chọn chiến lược / lọc bucket" nên AUTH giữ "Auth bypass" riêng.
     */
    public String displayName() {
        switch (this) {
            case ERROR:   return "Error-based";
            case BOOLEAN: return "Boolean-based";
            case TIME:    return "Time-based";
            case UNION:   return "Union-based";
            case INLINE:  return "Inline query";
            case STACKED: return "Stacked query";
            case OOB:     return "Out-of-band";
            case AUTH:    return "Auth bypass";
            default:      return name();
        }
    }
}
