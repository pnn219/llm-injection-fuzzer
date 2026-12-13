package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.regex.Pattern;

/**
 * Helper marker UNION cục bộ an toàn.
 *
 * <p>Marker UNION là token tổng hợp sinh cục bộ, giới hạn {@code [A-Za-z0-9_]+}, chiếu ra như một
 * hằng chuỗi — không mang tên schema/bảng/cột, không chứa credential hay dữ liệu riêng tư. Lớp này
 * chỉ validate/dẫn xuất token; không HTTP/AI/suy luận payload. Port nguyên văn từ code cũ.</p>
 */
public final class UnionMarker {

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_]+");
    private static final String PREFIX = "umk";

    private UnionMarker() {
    }

    /** {@code true} iff {@code marker} là token {@code [A-Za-z0-9_]+} không rỗng. */
    public static boolean isValid(String marker) {
        return marker != null && SAFE.matcher(marker).matches();
    }

    /**
     * Dẫn xuất marker an toàn từ một token tương quan bất kỳ: giữ lại ký tự {@code [A-Za-z0-9_]} và
     * thêm tiền tố cục bộ ổn định. Trả về {@code null} khi không còn ký tự an toàn (fail closed).
     */
    public static String fromToken(String rawToken) {
        if (rawToken == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(PREFIX);
        for (int i = 0; i < rawToken.length(); i++) {
            char c = rawToken.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '_') {
                sb.append(c);
            }
        }
        String marker = sb.toString();
        return marker.length() > PREFIX.length() ? marker : null;
    }
}
