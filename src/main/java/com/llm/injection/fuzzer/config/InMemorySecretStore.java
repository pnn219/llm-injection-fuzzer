package com.llm.injection.fuzzer.config;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

/** {@link SecretStore} trong bộ nhớ (test / tạm). Không bền qua restart; bản Montoya làm sau. */
public final class InMemorySecretStore implements SecretStore {

    private final Map<String, String> store = new ConcurrentHashMap<>();

    @Override
    public void put(String key, String value) {
        store.put(key, value);
    }

    @Override
    public Optional<String> get(String key) {
        return Optional.ofNullable(store.get(key));
    }

    @Override
    public void remove(String key) {
        store.remove(key);
    }
}
