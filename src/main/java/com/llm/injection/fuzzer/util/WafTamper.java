package com.llm.injection.fuzzer.util;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Các biến đổi né WAF (tamper) kiểu sqlmap — thuần, tất định, test được.
 *
 * <p>Mục đích: (1) building block tái dùng; (2) tham chiếu cụ thể cho prompt {@code adapt.txt}
 * (menu WAF-bypass). LLM cung cấp payload thường và liệt kê tên tamper ở {@code transforms}; controller
 * áp {@link #applyAll} trước khi gửi ({@code SendRequestTool}/{@code ConfirmTool}) — giữ thuần-LLM vì
 * LLM vẫn chọn chiến thuật, code chỉ biến đổi tất định cho reproducible. Tương ứng các tamper sqlmap:
 * space2comment, space2plus, randomcase (ở đây chuẩn hoá thành uppercase-keyword cho tất định),
 * versionedkeywords, URL-encode kép.</p>
 */
public final class WafTamper {

    // Từ khoá SQL hay bị WAF match — dùng cho uppercase/versioned.
    private static final Pattern KEYWORDS = Pattern.compile(
            "(?i)\\b(union|select|from|where|and|or|sleep|benchmark|order\\s+by|group\\s+by|having|"
                    + "waitfor|delay|pg_sleep|extractvalue|updatexml|concat|char|substring|case|when|then|else|end)\\b");

    private WafTamper() {
    }

    // sqlmap space2comment: thay mỗi khoảng trắng bằng inline comment rỗng (WAF chặn space giữa token).
    public static String space2comment(String s) {
        return s == null ? "" : s.replace(" ", "/**/");
    }

    // sqlmap space2plus: thay khoảng trắng bằng '+' (ngữ cảnh URL-decoded thành space).
    public static String space2plus(String s) {
        return s == null ? "" : s.replace(" ", "+");
    }

    // Viết hoa mọi từ khoá SQL (thay cho random-case, tất định để test): "union select" -> "UNION SELECT".
    public static String uppercaseKeywords(String s) {
        if (s == null) {
            return "";
        }
        Matcher m = KEYWORDS.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(m.group().toUpperCase(Locale.ROOT)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // sqlmap versionedkeywords (MySQL): bọc từ khoá trong versioned-comment để qua WAF, vẫn chạy trên MySQL.
    public static String versionedKeywords(String s) {
        if (s == null) {
            return "";
        }
        Matcher m = KEYWORDS.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String kw = m.group().toUpperCase(Locale.ROOT).replaceAll("\\s+", "");
            m.appendReplacement(sb, Matcher.quoteReplacement("/*!" + kw + "*/"));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // URL-encode kép (qua proxy giải mã một lần): percentEncode hai lần.
    public static String doubleUrlEncode(String s) {
        return s == null ? "" : PayloadEncoder.percentEncode(PayloadEncoder.percentEncode(s));
    }

    // '=' đơn (không thuộc ==,<=,>=,!=) → ' LIKE ' (sqlmap equaltolike): WAF chặn '=' nhưng giữ nguyên nghĩa
    // boolean (1 LIKE 1 = true, 1 LIKE 2 = false). Không đụng '--', '>=' … nhờ look-around.
    private static final Pattern EQ_SINGLE = Pattern.compile("(?<![<>!=])=(?!=)");

    public static String equalToLike(String s) {
        return s == null ? "" : EQ_SINGLE.matcher(s).replaceAll(" LIKE ");
    }

    // 'X=Y' (toán hạng chữ/số) → 'X BETWEEN Y AND Y' (sqlmap between): né '=' mà vẫn đúng boolean
    // (1 BETWEEN 1 AND 1 = true, 1 BETWEEN 2 AND 2 = false). Chỉ bắt cặp \w=\w nên không phá '-- -'.
    private static final Pattern EQ_OPERANDS = Pattern.compile("(\\w+)\\s*=\\s*(\\w+)");

    public static String between(String s) {
        if (s == null) {
            return "";
        }
        Matcher m = EQ_OPERANDS.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(m.group(1) + " BETWEEN " + m.group(2) + " AND " + m.group(2)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Áp lần lượt các tamper cấu trúc (tên từ mảng {@code transforms} của LLM) lên payload — controller gọi
     * trước khi gửi (LLM cung cấp payload thường, không tự mã hoá). Chỉ áp các biến đổi round-trip an toàn qua
     * percent-encode: {@code space2comment}, {@code uppercase_keywords}, {@code versioned_keywords},
     * {@code equaltolike}, {@code between}. Các tamper tầng TRANSPORT ({@code url_encode}, {@code space2plus},
     * {@code double_url_encode}) và tên lạ/rỗng → bỏ qua: mutator/{@code PayloadEncoder} đã percent-encode theo
     * vị trí nên áp ở đây sẽ encode chồng (hỏng payload). Thuần.
     */
    public static String applyAll(java.util.List<String> tampers, String payload) {
        if (payload == null) {
            return "";
        }
        if (tampers == null || tampers.isEmpty()) {
            return payload;
        }
        String p = payload;
        for (String t : tampers) {
            if (t == null) {
                continue;
            }
            switch (t.toLowerCase(Locale.ROOT).replaceAll("[\\s_-]", "")) {
                case "space2comment":
                case "inlinecomment":
                    p = space2comment(p);
                    break;
                case "randomcase":
                case "caseswap":
                case "uppercasekeywords":
                    p = uppercaseKeywords(p);
                    break;
                case "versionedkeywords":
                case "versioned":
                case "versionedcomment":
                    p = versionedKeywords(p);
                    break;
                case "equaltolike":
                case "eq2like":
                    p = equalToLike(p);
                    break;
                case "between":
                case "eq2between":
                    p = between(p);
                    break;
                default:
                    // url_encode / space2plus / double_url_encode / tên lạ → bỏ QUA ở đây. Đây là các biến
                    // đổi tầng TRANSPORT: mutator (PayloadEncoder.percentEncode theo vị trí, mặc định bật)
                    // đã sở hữu việc mã hóa trên dây. Nếu áp ở đây sẽ bị encode chồng (space2plus → %2B =
                    // '+' literal chứ không phải space; double_url_encode → triple-encode). Để mutator lo.
                    break;
            }
        }
        return p;
    }
}
