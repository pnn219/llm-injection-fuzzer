package com.llm.injection.fuzzer.model;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import com.llm.injection.fuzzer.util.Hashing;

/**
 * Hash <b>ổn định</b> của một response, tính duy nhất tại đây rồi dùng chung cho oracle,
 * memory và prompt.
 *
 * <p>Tính từ {@link ResponseView}; lưu <b>cả thành phần thô</b> (status + content-type + structural
 * skeleton) <b>lẫn hash chuẩn hóa</b> {@link #sigHash()}. Skeleton v1 bỏ token động để hai
 * response chỉ khác nội dung động (số/UUID/hex/CSRF) vẫn cho cùng fingerprint:</p>
 * <ul>
 *   <li><b>HTML</b> → chuỗi tên thẻ theo thứ tự (bỏ text/thuộc tính/giá trị động);</li>
 *   <li><b>text/JSON</b> → chuẩn hóa: lowercase, UUID→{@code #u}, hex dài→{@code #h}, dãy số→{@code #},
 *       gộp khoảng trắng.</li>
 * </ul>
 *
 * <p>Bất biến, tất định, không I/O. v2 (còn mở): skeleton theo cấu trúc sâu hơn, embedding.</p>
 */
public final class ResponseFingerprint {

    /** Chặn độ dài đầu vào khi dựng skeleton (an toàn tài nguyên). */
    public static final int MAX_INPUT_LENGTH = 8192;

    private static final Pattern HTML_TAG = Pattern.compile("<\\s*/?\\s*([a-zA-Z][a-zA-Z0-9]*)");
    private static final Pattern LOOKS_HTML = Pattern.compile("<\\s*/?\\s*[a-zA-Z!]");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    /** Token ngẫu nhiên dài (CSRF/session/base64…) — strip để hash ổn định qua các lượt. */
    private static final Pattern LONG_TOKEN = Pattern.compile("[A-Za-z0-9_\\-]{20,}");
    private static final Pattern LONG_HEX = Pattern.compile("\\b[0-9a-fA-F]{16,}\\b");
    private static final Pattern DIGITS = Pattern.compile("\\d+");
    private static final Pattern WS = Pattern.compile("\\s+");

    private final int statusCode;
    private final String contentType;
    private final String skeleton;
    private final String sigHash;

    private ResponseFingerprint(int statusCode, String contentType, String skeleton, String sigHash) {
        this.statusCode = statusCode;
        this.contentType = contentType;
        this.skeleton = skeleton;
        this.sigHash = sigHash;
    }

    /** Dựng fingerprint từ một response. */
    public static ResponseFingerprint of(ResponseView view) {
        Objects.requireNonNull(view, "view");
        int status = view.statusCode();
        String ctype = normalizeContentType(view.contentType());
        String skeleton = skeleton(view.body());
        String hash = Hashing.sha256Hex(status + "|" + ctype + "|" + skeleton);
        return new ResponseFingerprint(status, ctype, skeleton, hash);
    }

    public int statusCode() {
        return statusCode;
    }

    /** Content-type đã bỏ tham số (vd "text/html; charset=utf-8" → "text/html"). */
    public String contentType() {
        return contentType;
    }

    /** Khung cấu trúc đã strip token động (thành phần thô, giải thích được). */
    public String skeleton() {
        return skeleton;
    }

    /** Khóa exact (hex SHA-256) — fast-path của memory signature. */
    public String sigHash() {
        return sigHash;
    }

    private static String normalizeContentType(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String ct = raw;
        int semi = ct.indexOf(';');
        if (semi >= 0) {
            ct = ct.substring(0, semi);
        }
        return ct.trim().toLowerCase(Locale.ROOT);
    }

    private static String skeleton(String body) {
        if (body == null || body.isEmpty()) {
            return "";
        }
        String input = body.length() > MAX_INPUT_LENGTH ? body.substring(0, MAX_INPUT_LENGTH) : body;
        if (LOOKS_HTML.matcher(input).find()) {
            StringBuilder tags = new StringBuilder();
            java.util.regex.Matcher m = HTML_TAG.matcher(input);
            while (m.find()) {
                if (tags.length() > 0) {
                    tags.append(' ');
                }
                tags.append(m.group(1).toLowerCase(Locale.ROOT));
            }
            return tags.toString();
        }
        String norm = input.toLowerCase(Locale.ROOT);
        norm = UUID.matcher(norm).replaceAll("#u");
        // Token dài ngẫu nhiên (CSRF/session/base64) trước, để chuỗi mỗi-lượt-khác không làm lệch hash.
        norm = LONG_TOKEN.matcher(norm).replaceAll("#t");
        norm = LONG_HEX.matcher(norm).replaceAll("#h");
        norm = DIGITS.matcher(norm).replaceAll("#");
        norm = WS.matcher(norm).replaceAll(" ").trim();
        return norm;
    }
}
