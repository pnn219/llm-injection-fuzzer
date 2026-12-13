package com.llm.injection.fuzzer.core.llm;

/**
 * Trung hoà nội dung do <b>kẻ tấn công kiểm soát</b> (response của target, hoặc NL insight đã lưu ở
 * memory từ run trước) trước khi nhúng vào prompt LLM — chống prompt-injection / memory-poisoning.
 *
 * <p>Triết lý (OWASP LLM01): không cố "phát hiện" câu lệnh độc theo từ khoá (arms-race, dễ né). Thay
 * vào đó (1) phán quyết lỗ hổng là tất định do oracle, không do LLM (rule #1 system prompt); (2) cô lập
 * dữ liệu không tin cậy + <b>vô hiệu hoá cấu trúc breakout</b> để nội dung độc không thể "thoát" khỏi ô
 * dữ liệu và giả làm chỉ thị/ngữ pháp context; (3) system prompt tuyên bố rõ phần này là DATA.</p>
 *
 * <p>Thuần, không I/O, tất định (dễ test).</p>
 */
public final class PromptSanitizer {

    /** Độ dài mặc định cho một mẩu nội dung không tin cậy nhúng vào context. */
    public static final int DEFAULT_MAX = 240;

    /**
     * Ký tự DATAMARK (spotlighting — Microsoft, arXiv 2403.14720): nối các từ của span không tin cậy thay
     * cho dấu cách → tạo tín hiệu liên tục "đây là dữ liệu" mà model khó bị vượt qua (mạnh hơn delimiter
     * vốn có thể bị đoán/giả). Chọn {@code ¦} (U+00A6 broken bar): hiếm trong prose và <b>không</b> là toán
     * tử SQL — tránh trùng {@code ^} (XOR của MySQL) để system prompt "đừng tự sinh marker" không vô tình
     * ức chế payload XOR.
     */
    public static final char DATAMARK = '¦';

    private PromptSanitizer() {
    }

    /**
     * Datamark một chuỗi đã {@link #neutralize} (spotlighting-datamarking): thay mọi dấu cách bằng
     * {@link #DATAMARK}. System prompt dặn model coi mọi text có {@code ^} là dữ liệu thuần, không obey.
     */
    public static String datamark(String neutralized) {
        if (neutralized == null || neutralized.isEmpty()) {
            return "";
        }
        return neutralized.replace(' ', DATAMARK);
    }

    /** Tiện ích: {@link #neutralize} rồi {@link #datamark} — dùng khi nhúng nội dung target/memory vào prompt. */
    public static String neutralizeAndDatamark(String raw, int maxLen) {
        return datamark(neutralize(raw, maxLen));
    }

    public static String neutralize(String raw) {
        return neutralize(raw, DEFAULT_MAX);
    }

    /**
     * Trả về chuỗi 1 dòng, an toàn để nhúng: bỏ ký tự điều khiển/ẩn, gộp whitespace, vô hiệu ký tự
     * ngữ pháp context ({@code ;}), markdown fence ({@code `}) và role-marker kiểu chat; cắt {@code maxLen}.
     *
     * @param maxLen &gt;0 để cắt; ≤0 giữ nguyên độ dài.
     */
    public static String neutralize(String raw, int maxLen) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = raw;
        // 1) Bỏ ký tự điều khiển C0 + ẩn (soft-hyphen, zero-width, bidi override, BOM) — hay dùng để giấu
        //    breakout / đảo chiều hiển thị.
        s = s.replaceAll("[\\p{Cntrl}\\u00AD\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]", " ");
        // 2) Gộp mọi whitespace (newline/tab) → 1 space: chặn chèn "dòng chỉ thị" hay lượt role mới.
        s = s.replaceAll("\\s+", " ");
        // 3) Vô hiệu ký tự ngữ pháp: ';' tách field trong context "key=value; …" → ',' ; '`' mở code-fence → '\''.
        s = s.replace(';', ',').replace('`', '\'');
        // 4) Vô hiệu role-marker kiểu chat (dữ liệu hợp lệ của ta không bao giờ cần "system:/assistant:/user:").
        s = s.replaceAll("(?i)\\b(system|assistant|user|tool)\\s*:", "$1-");
        s = s.trim();
        if (maxLen > 0 && s.length() > maxLen) {
            s = s.substring(0, maxLen).trim() + "…";
        }
        return s;
    }
}
