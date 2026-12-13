package com.llm.injection.fuzzer.memory;

import java.util.Locale;
import java.util.Objects;

import com.llm.injection.fuzzer.model.ParamLocation;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.model.ParamType;
import com.llm.injection.fuzzer.model.ResponseFingerprint;
import com.llm.injection.fuzzer.util.Hashing;

/**
 * Định danh tình huống của memory (bảng signature). Lưu <b>cả thành phần thô lẫn hash
 * chuẩn hóa</b>: host + path + method + param_name + param_loc + param_type + resp_fp, và
 * {@link #sigHash()} = hash toàn bộ (khóa exact / fast-path).
 *
 * <p>Bất biến, tất định, không I/O. Dựng từ {@link ParamTarget} + {@link ResponseFingerprint}.
 * Chuẩn hóa: host lowercase bỏ port mặc định; path bỏ trailing slash; method uppercase.</p>
 */
public final class ContextSignature {

    private final String host;
    private final String path;
    private final String method;
    private final String paramName;
    private final ParamLocation paramLoc;
    private final ParamType paramType;
    private final String respFp;
    private final String sigHash;

    private ContextSignature(String host, String path, String method, String paramName,
            ParamLocation paramLoc, ParamType paramType, String respFp, String sigHash) {
        this.host = host;
        this.path = path;
        this.method = method;
        this.paramName = paramName;
        this.paramLoc = paramLoc;
        this.paramType = paramType;
        this.respFp = respFp;
        this.sigHash = sigHash;
    }

    public static ContextSignature of(ParamTarget target, ResponseFingerprint fingerprint) {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(fingerprint, "fingerprint");

        String host = normalizeHost(target.host());
        String path = normalizePath(target.path());
        String method = target.method().toUpperCase(Locale.ROOT);
        String paramName = target.paramName();
        ParamLocation loc = target.location();
        ParamType type = target.paramType();
        String respFp = fingerprint.sigHash();

        String sigHash = Hashing.sha256Hex(String.join("\u0000",
                host, path, method, paramName, loc.name(), type.name(), respFp));
        return new ContextSignature(host, path, method, paramName, loc, type, respFp, sigHash);
    }

    /**
     * Dựng lại từ dòng đã lưu (SqliteStore hydrate) — nhận thẳng thành phần + sigHash, không tính lại.
     * Chỉ dùng cho persistence; tạo mới từ request thì dùng {@link #of}.
     */
    public static ContextSignature ofRaw(String host, String path, String method, String paramName,
            ParamLocation paramLoc, ParamType paramType, String respFp, String sigHash) {
        return new ContextSignature(
                Objects.requireNonNull(host, "host"),
                Objects.requireNonNull(path, "path"),
                Objects.requireNonNull(method, "method"),
                Objects.requireNonNull(paramName, "paramName"),
                Objects.requireNonNull(paramLoc, "paramLoc"),
                Objects.requireNonNull(paramType, "paramType"),
                Objects.requireNonNull(respFp, "respFp"),
                Objects.requireNonNull(sigHash, "sigHash"));
    }

    public String host() {
        return host;
    }

    public String path() {
        return path;
    }

    public String method() {
        return method;
    }

    public String paramName() {
        return paramName;
    }

    public ParamLocation paramLoc() {
        return paramLoc;
    }

    public ParamType paramType() {
        return paramType;
    }

    /** Hash fingerprint response (từ {@link ResponseFingerprint#sigHash()}). */
    public String respFp() {
        return respFp;
    }

    /** Khóa exact (hex SHA-256 toàn bộ cột) — fast-path của recall. */
    public String sigHash() {
        return sigHash;
    }

    /** host: lowercase, bỏ port mặc định (:80/:443). */
    static String normalizeHost(String raw) {
        String h = raw.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(":80")) {
            return h.substring(0, h.length() - 3);
        }
        if (h.endsWith(":443")) {
            return h.substring(0, h.length() - 4);
        }
        return h;
    }

    /** path: bỏ trailing slash (giữ nguyên root "/"). */
    static String normalizePath(String raw) {
        String p = raw.trim();
        if (p.length() > 1 && p.endsWith("/")) {
            return p.substring(0, p.length() - 1);
        }
        return p;
    }
}
