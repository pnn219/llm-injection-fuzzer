package com.llm.injection.fuzzer.core.controller;

import java.util.Objects;
import java.util.regex.Pattern;

import burp.api.montoya.scope.Scope;

/**
 * Gác scope + chặn payload phá hủy (doc 9 / 10.1 — {@code ScopeSafetyGuard}).
 *
 * <p>Từ chối request ngoài Burp Scope; "Block destructive payloads" <b>mặc định bật</b> (người dùng
 * tự chịu khi tắt). Kiểm payload phá hủy là thuần (regex), tách khỏi Montoya để test; scope check
 * qua {@link Scope#isInScope(String)}.</p>
 */
public final class ScopeSafetyGuard {

    /** Từ khóa SQL/OS phá hủy — chặn khi bật (payload dò SQLi chỉ cần read-only: SELECT/SLEEP/UNION). */
    private static final Pattern DESTRUCTIVE = Pattern.compile(
            "\\b(drop|delete|truncate|alter|update|insert|create|rename|replace|grant|revoke|shutdown"
                    + "|xp_cmdshell|sp_executesql)\\b"
                    + "|into\\s+(out|dump)file|load_file\\s*\\(",
            Pattern.CASE_INSENSITIVE);

    private final Scope scope;
    private final boolean blockDestructive;
    private final boolean enforceScope;

    public ScopeSafetyGuard(Scope scope, boolean blockDestructive) {
        this(scope, blockDestructive, true);
    }

    public ScopeSafetyGuard(Scope scope, boolean blockDestructive, boolean enforceScope) {
        this.scope = Objects.requireNonNull(scope, "scope");
        this.blockDestructive = blockDestructive;
        this.enforceScope = enforceScope;
    }

    public boolean inScope(String url) {
        return scope.isInScope(url);
    }

    public boolean enforceScope() {
        return enforceScope;
    }

    public boolean blockDestructive() {
        return blockDestructive;
    }

    /** true nếu payload chứa thao tác phá hủy (thuần, không phụ thuộc cờ bật/tắt). */
    public static boolean isDestructive(String payload) {
        return payload != null && DESTRUCTIVE.matcher(payload).find();
    }

    /**
     * Cho phép gửi? Chỉ chặn ngoài-scope khi {@code enforceScope} bật (nhất quán với TaskLauncher),
     * và (không chặn phá hủy hoặc payload không phá hủy).
     */
    public boolean allows(String url, String payload) {
        if (enforceScope && !inScope(url)) {
            return false;
        }
        return !(blockDestructive && isDestructive(payload));
    }
}
