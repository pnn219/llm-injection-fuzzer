package com.llm.injection.fuzzer.http;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hỗ trợ auto-refresh CSRF token cho endpoint stateful (vd form login PortSwigger): token dùng-một-lần
 * gắn session → replay request đã chụp sẽ bị 400 "Invalid CSRF token". Trước mỗi lần gửi, {@link
 * BurpHttpExecutor} GET lại trang form để lấy token + session cookie tươi rồi ghi đè.
 *
 * <p>Lớp này giữ phần thuần (nhận diện tên param CSRF + rút token từ HTML) để test headless; phần gửi
 * HTTP + ghi đè request (Montoya) nằm ở {@link BurpHttpExecutor} (mọi HTTP tới target đi qua
 * executor đó).</p>
 */
public final class CsrfRefresher {

    /** Tên param CSRF phổ biến (đủ đặc thù để không bắt nhầm param thường như "token" trơ). */
    private static final Pattern CSRF_NAME = Pattern.compile(
            "(?i)(csrf|xsrf|authenticity_token|csrfmiddlewaretoken|requestverificationtoken|anti.?forgery)");

    private CsrfRefresher() {
    }

    /** Tên param CSRF đầu tiên trong danh sách (null nếu không có) — dùng để quyết định có refresh không. */
    public static String findCsrfParam(List<String> paramNames) {
        if (paramNames == null) {
            return null;
        }
        for (String name : paramNames) {
            if (name != null && CSRF_NAME.matcher(name).find()) {
                return name;
            }
        }
        return null;
    }

    public static boolean isCsrfParamName(String name) {
        return name != null && CSRF_NAME.matcher(name).find();
    }

    /**
     * Rút giá trị token tươi của {@code paramName} từ HTML form. Hỗ trợ {@code <input name=".."
     * value="..">} cả 2 thứ tự thuộc tính + nháy đơn/kép. Trả "" nếu không thấy.
     */
    public static String extractToken(String html, String paramName) {
        if (html == null || paramName == null || paramName.isEmpty()) {
            return "";
        }
        String p = Pattern.quote(paramName);
        // name="x" ... value="TOKEN"
        Matcher m1 = Pattern.compile("(?is)name\\s*=\\s*[\"']" + p
                + "[\"'][^>]*?value\\s*=\\s*[\"']([^\"']*)[\"']").matcher(html);
        if (m1.find()) {
            return m1.group(1);
        }
        // value="TOKEN" ... name="x"  (thứ tự ngược)
        Matcher m2 = Pattern.compile("(?is)value\\s*=\\s*[\"']([^\"']*)[\"'][^>]*?name\\s*=\\s*[\"']" + p
                + "[\"']").matcher(html);
        if (m2.find()) {
            return m2.group(1);
        }
        return "";
    }
}
