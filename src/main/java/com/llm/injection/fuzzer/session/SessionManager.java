package com.llm.injection.fuzzer.session;

import java.util.Objects;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Quản lý phiên khi fuzz site cần đăng nhập.
 *
 * <p>Giữ một {@code loginRequest} (request đăng nhập người dùng cấu hình) và phát hiện mất phiên qua
 * {@link LoginDetector}. Khi phát hiện, <b>replay login</b> qua {@link BurpHttpExecutor} (cửa mạng duy
 * nhất) — Burp tự nhận {@code Set-Cookie} vào cookie jar của phiên, nên request kế thừa cookie mới.</p>
 *
 * <p>Phần quyết định (có cần re-login?) tất định/test headless; việc gửi login là I/O qua executor
 * (mock khi test). Không giữ vòng lặp — {@code TaskController} gọi khi muốn (chưa wiring mặc định).</p>
 */
public final class SessionManager {

    private final BurpHttpExecutor executor;
    private final HttpRequest loginRequest; // nullable — không cấu hình login ⇒ không re-login
    private final LoginDetector detector;
    private volatile int reloginCount;
    private volatile ResponseView lastLoginView; // view của lần replay login gần nhất (để UI hiện request setup)

    public SessionManager(BurpHttpExecutor executor, HttpRequest loginRequest, LoginDetector detector) {
        this.executor = Objects.requireNonNull(executor, "executor");
        this.loginRequest = loginRequest;
        this.detector = detector == null ? LoginDetector.defaults() : detector;
    }

    /** {@code true} nếu có cấu hình login và detector có thể dùng. */
    public boolean canRelogin() {
        return loginRequest != null;
    }

    public boolean isLoggedOut(ResponseView last) {
        return detector.isLoggedOut(last);
    }

    /**
     * Nếu {@code last} có dấu hiệu mất phiên và có {@code loginRequest} → gửi lại login và trả
     * {@code true} (đã re-login). Ngược lại {@code false} (không làm gì).
     */
    public boolean reloginIfNeeded(ResponseView last) {
        if (loginRequest == null || !detector.isLoggedOut(last)) {
            return false;
        }
        lastLoginView = executor.sendAsView(loginRequest); // Giữ view → controller ghi attempt cho UI
        reloginCount++;
        return true;
    }

    public int reloginCount() {
        return reloginCount;
    }

    /** View của lần replay login gần nhất ({@code null} nếu chưa re-login) — để UI hiện request setup. */
    public ResponseView lastLoginView() {
        return lastLoginView;
    }

    /** Request đăng nhập đã cấu hình ({@code null} nếu không có) — để dựng raw request cho UI. */
    public HttpRequest loginRequest() {
        return loginRequest;
    }
}
