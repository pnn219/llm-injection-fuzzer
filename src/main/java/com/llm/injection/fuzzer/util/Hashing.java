package com.llm.injection.fuzzer.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Hash tất định dùng chung (fingerprint response + context signature của memory).
 *
 * <p>Thuần, không I/O/state. SHA-256 hex-lowercase.</p>
 */
public final class Hashing {

    private Hashing() {
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 luôn có trong mọi JVM chuẩn.
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
