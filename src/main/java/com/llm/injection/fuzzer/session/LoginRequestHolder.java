package com.llm.injection.fuzzer.session;

import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Giữ request đăng nhập người dùng chỉ định (qua context menu "Set login request") để
 * {@link SessionManager} replay khi mất phiên. Chia sẻ giữa UI/context-menu và các task; bền luồng
 * ({@code volatile}). Rỗng ⇒ không re-login.
 */
public final class LoginRequestHolder {

    private volatile HttpRequest loginRequest;

    public void set(HttpRequest request) {
        this.loginRequest = request;
    }

    public void clear() {
        this.loginRequest = null;
    }

    /** null nếu chưa cấu hình login request. */
    public HttpRequest get() {
        return loginRequest;
    }

    public boolean isPresent() {
        return loginRequest != null;
    }
}
