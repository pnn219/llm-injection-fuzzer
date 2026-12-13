package com.llm.injection.fuzzer.util;

import java.nio.charset.StandardCharsets;

import com.llm.injection.fuzzer.model.ParamLocation;

/**
 * Mã hóa payload theo vị trí tham số để ký tự đặc biệt (space, {@code & = + # ; "} ...) không phá vỡ
 * request (doc: MontoyaRequestMutator encoding). Thuần, test headless.
 *
 * <ul>
 *   <li>{@link ParamLocation#QUERY}/{@link ParamLocation#BODY}/{@link ParamLocation#COOKIE}:
 *       percent-encode (RFC 3986 unreserved giữ nguyên; còn lại {@code %XX} UTF-8).</li>
 *   <li>{@link ParamLocation#JSON}: escape chuỗi JSON (", \\, control) — giá trị nằm trong ngữ cảnh
 *       chuỗi JSON.</li>
 *   <li>MULTIPART/HEADER: trả thô (Burp/đa phần dạng tự xử lý).</li>
 * </ul>
 *
 * <p>Một số bản Montoya có thể tự encode value tham số URL → có nguy cơ double-encode; vì vậy
 * {@link com.llm.injection.fuzzer.core.tools.MontoyaRequestMutator} cho bật/tắt qua cờ (mặc định bật)
 * để chỉnh khi chạy thật trên Burp.</p>
 */
public final class PayloadEncoder {

    private PayloadEncoder() {
    }

    /** Mã hóa {@code payload} phù hợp {@code location}. */
    public static String encode(ParamLocation location, String payload) {
        if (payload == null) {
            return "";
        }
        switch (location) {
            case QUERY:
            case BODY:
            case COOKIE:
                return percentEncode(payload);
            case JSON:
                return jsonEscape(payload);
            case MULTIPART:
            case HEADER:
            default:
                return payload;
        }
    }

    /**
     * Mã hóa mọi ký tự thành XML numeric entity ({@code &#xHH;}) — ngữ cảnh body XML. WAF chặn từ khóa SQL
     * (SELECT/AND/...) không khớp vì chỉ thấy entity; XML parser decode lại nguyên payload trước khi SQL chạy
     * (kỹ thuật filter-bypass chuẩn). Tổng quát cho mọi injection vào phần tử XML.
     */
    public static String xmlEntityEncode(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length() * 6);
        for (int i = 0; i < raw.length(); i++) {
            sb.append("&#x").append(Integer.toHexString(raw.charAt(i))).append(';');
        }
        return sb.toString();
    }

    /** Percent-encode: giữ {@code A-Za-z0-9 - _ . ~}; phần còn lại thành {@code %XX} (UTF-8, hoa). */
    public static String percentEncode(String raw) {
        StringBuilder sb = new StringBuilder(raw.length() + 8);
        for (byte b : raw.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xF, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
            }
        }
        return sb.toString();
    }

    /** Escape nội dung chuỗi JSON (không bọc dấu nháy): {@code " \\ \b \f \n \r \t} + control {@code \\uXXXX}. */
    public static String jsonEscape(String raw) {
        StringBuilder sb = new StringBuilder(raw.length() + 8);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
