package com.llm.injection.fuzzer.config;

import java.util.Objects;
import java.util.Optional;

import burp.api.montoya.persistence.Preferences;

/**
 * {@link SecretStore} bền qua restart Burp bằng {@code Persistence.preferences()} (lưu ở cấu hình user
 * của Burp, không theo project). Chữ ký Montoya 2025.5 đã kiểm chứng
 * ({@code getString/setString/deleteString}).
 *
 * <p>Giá trị (gồm API key) lưu dạng chuỗi trong Burp preferences — <b>không mã hóa</b> (xem
 * {@link EncryptingSecretStore} cho lớp mã hóa bọc ngoài). Khóa được thêm tiền tố {@value #PREFIX} để không đụng key extension khác.</p>
 */
public final class MontoyaSecretStore implements SecretStore {

    private static final String PREFIX = "llm-injection-fuzzer.";

    private final Preferences preferences;

    public MontoyaSecretStore(Preferences preferences) {
        this.preferences = Objects.requireNonNull(preferences, "preferences");
    }

    @Override
    public void put(String key, String value) {
        if (value == null) {
            remove(key);
            return;
        }
        preferences.setString(PREFIX + key, value);
    }

    @Override
    public Optional<String> get(String key) {
        return Optional.ofNullable(preferences.getString(PREFIX + key));
    }

    @Override
    public void remove(String key) {
        preferences.deleteString(PREFIX + key);
    }
}
