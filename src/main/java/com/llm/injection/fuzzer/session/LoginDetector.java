package com.llm.injection.fuzzer.session;

import java.util.List;
import java.util.Locale;

import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Heuristic phát hiện response "đã đăng xuất / hết phiên" (doc: session/SessionManager) — tất định,
 * thuần, test headless.
 *
 * <p>Chốt logged-out khi: status {@code 401/403}, hoặc body chứa một trong các marker cấu hình
 * (vd "session expired", "please log in"). Response không đọc được ⇒ không kết luận (false) để tránh
 * re-login nhầm.</p>
 */
public final class LoginDetector {

    private static final List<String> DEFAULT_MARKERS = List.of(
            "session expired", "please log in", "please login", "login required",
            "you must be logged in", "authentication required", "sign in to continue");

    private final List<String> markers;

    private LoginDetector(List<String> markers) {
        this.markers = List.copyOf(markers);
    }

    public static LoginDetector defaults() {
        return new LoginDetector(DEFAULT_MARKERS);
    }

    /** Dùng marker tùy chỉnh (vd chuỗi trang login riêng của mục tiêu). */
    public static LoginDetector of(List<String> markers) {
        return new LoginDetector(markers == null ? List.of() : markers);
    }

    public boolean isLoggedOut(ResponseView view) {
        if (view == null || !view.readable()) {
            return false;
        }
        int status = view.statusCode();
        if (status == 401 || status == 403) {
            return true;
        }
        String body = view.body();
        if (body == null || body.isEmpty()) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        for (String m : markers) {
            if (!m.isEmpty() && lower.contains(m.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }
}
