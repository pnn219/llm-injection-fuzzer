package com.llm.injection.fuzzer.config;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Bọc một {@link SecretStore} và <b>mã hóa giá trị</b> trước khi lưu (AES-256-GCM).
 *
 * <p>Nguồn khóa chưa chốt (passphrase người dùng / OS keystore). Ở đây khóa được
 * <b>dẫn xuất cục bộ</b> (SHA-256 của salt ứng dụng + {@code user.name}) — chỉ <b>chống đọc thô</b> file
 * cấu hình Burp, không phải mã hóa mạnh (khóa dẫn xuất được trên cùng máy). Prefix {@value #PREFIX} đánh
 * dấu bản mã; giá trị không có prefix (plaintext cũ) được đọc nguyên (migration).</p>
 */
public final class EncryptingSecretStore implements SecretStore {

    private static final String PREFIX = "enc:v1:";
    private static final String APP_SALT = "llm-injection-fuzzer/secret/v1";
    private static final int GCM_TAG_BITS = 128;
    private static final int IV_LEN = 12;

    private final SecretStore delegate;
    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public EncryptingSecretStore(SecretStore delegate) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        this.key = deriveKey();
    }

    @Override
    public void put(String keyName, String value) {
        if (value == null) {
            delegate.remove(keyName);
            return;
        }
        delegate.put(keyName, encrypt(value));
    }

    @Override
    public Optional<String> get(String keyName) {
        return delegate.get(keyName).map(this::decrypt);
    }

    @Override
    public void remove(String keyName) {
        delegate.remove(keyName);
    }

    private String encrypt(String plain) {
        try {
            byte[] iv = new byte[IV_LEN];
            random.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return PREFIX + Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            return plain; // fail-open: thà lưu plaintext còn hơn mất cấu hình
        }
    }

    private String decrypt(String stored) {
        if (stored == null || !stored.startsWith(PREFIX)) {
            return stored; // plaintext cũ (migration)
        }
        try {
            byte[] raw = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            byte[] iv = new byte[IV_LEN];
            System.arraycopy(raw, 0, iv, 0, IV_LEN);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] pt = c.doFinal(raw, IV_LEN, raw.length - IV_LEN);
            return new String(pt, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return ""; // bản mã hỏng → coi như chưa cấu hình
        }
    }

    private static SecretKeySpec deriveKey() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(APP_SALT.getBytes(StandardCharsets.UTF_8));
            md.update(System.getProperty("user.name", "u").getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(md.digest(), "AES");
        } catch (Exception e) {
            throw new IllegalStateException("Cannot derive key", e);
        }
    }
}
