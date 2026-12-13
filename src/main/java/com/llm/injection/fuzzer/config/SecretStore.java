package com.llm.injection.fuzzer.config;

import java.util.Optional;

/**
 * Lưu bí mật (API key): Burp project settings + file mã hóa.
 *
 * <p>Interface để tách khỏi Montoya (test headless). v1 có {@link InMemorySecretStore}; bản Montoya-
 * backed (persistence) + mã hóa file làm khi dựng BurpExtension.</p>
 */
public interface SecretStore {

    void put(String key, String value);

    Optional<String> get(String key);

    void remove(String key);
}
