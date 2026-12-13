package com.llm.injection.fuzzer.util;

/**
 * So khác thân response — helper tất định, có chặn tài nguyên (dùng cho so khác response ở
 * {@code BooleanBasedOracle}).
 *
 * <p>Đây là bản so-khớp tương đồng duy nhất của dự án; nơi khác không tự thêm Levenshtein thứ hai.
 * Port từ {@code engine/sqli/oracle/BodySimilarity} cũ — thuần, không I/O/clock/random, không state.</p>
 *
 * <p>Chặn an toàn: Levenshtein đầy đủ là O(n*m) cả thời gian lẫn bộ nhớ nên hai body lớn có thể cấp
 * phát ma trận nhiều GB. Vì vậy cắt mỗi đầu vào còn {@link #MAX_INPUT_LENGTH} ký tự và chạy edit
 * distance hai-hàng (O(min(n,m)) bộ nhớ). Tỉ lệ trả về = {@code 1 - distance/maxLen}, kẹp [0,1].</p>
 */
public final class Diff {

    /** Ngưỡng cắt áp cho mỗi đầu vào trước khi chạy DP hai-hàng. */
    public static final int MAX_INPUT_LENGTH = 8192;

    private Diff() {
    }

    /**
     * Tỉ lệ tương đồng trong [0.0, 1.0].
     *
     * <p>Xử lý trước: {@code null} một phía → {@code 0.0}; hai chuỗi bằng nhau → {@code 1.0}.
     * Ngược lại cắt về {@link #MAX_INPUT_LENGTH} rồi so bằng Levenshtein hai-hàng.</p>
     */
    public static double ratio(String s1, String s2) {
        if (s1 == null || s2 == null) {
            return 0.0;
        }
        if (s1.equals(s2)) {
            return 1.0;
        }
        int fullMax = Math.max(s1.length(), s2.length());
        if (fullMax == 0) {
            return 1.0;
        }
        // Chênh độ dài thật là cận dưới của edit distance (toán học). Khi body lớn hơn ngưỡng cắt, khác
        // biệt ở phần đuôi (vượt {@link #MAX_INPUT_LENGTH}) bị mất khi so prefix → dùng chênh độ dài làm
        // sàn để không báo "giống nhau" nhầm (vd TRUE nhiều hàng vs FALSE ít hàng, khác nhau ở cuối trang).
        int lenDiff = Math.abs(s1.length() - s2.length());
        String a = s1.length() > MAX_INPUT_LENGTH ? s1.substring(0, MAX_INPUT_LENGTH) : s1;
        String b = s2.length() > MAX_INPUT_LENGTH ? s2.substring(0, MAX_INPUT_LENGTH) : s2;
        int distance = Math.max(levenshteinDistance(a, b), lenDiff);
        double ratio = 1.0 - (double) distance / fullMax;
        if (ratio < 0.0) {
            return 0.0;
        }
        if (ratio > 1.0) {
            return 1.0;
        }
        return ratio;
    }

    /** Levenshtein hai-hàng (O(min(n,m)) bộ nhớ). Đầu vào đã được chặn độ dài. */
    private static int levenshteinDistance(String s1, String s2) {
        if (s1.length() < s2.length()) {
            String tmp = s1;
            s1 = s2;
            s2 = tmp;
        }

        int[] previous = new int[s2.length() + 1];
        int[] current = new int[s2.length() + 1];

        for (int j = 0; j <= s2.length(); j++) {
            previous[j] = j;
        }

        for (int i = 1; i <= s1.length(); i++) {
            current[0] = i;
            char c1 = s1.charAt(i - 1);
            for (int j = 1; j <= s2.length(); j++) {
                int cost = (c1 == s2.charAt(j - 1)) ? 0 : 1;
                current[j] = Math.min(Math.min(
                        current[j - 1] + 1,
                        previous[j] + 1),
                        previous[j - 1] + cost);
            }
            int[] swap = previous;
            previous = current;
            current = swap;
        }

        return previous[s2.length()];
    }
}
