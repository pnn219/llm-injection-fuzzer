package com.llm.injection.fuzzer.core.oracle;

import java.util.Objects;

/**
 * Một tương tác out-of-band thu tại Burp Collaborator (DTO bất biến, không I/O).
 *
 * <p>Controller ({@code ResponseAnalyzer} qua {@code CollaboratorClient}) thu các interaction rồi
 * đưa vào {@link OracleContext#oobInteractions()} cho {@code OutOfBandOracle} chấm — <b>oracle không
 * tự poll</b>. {@code token} là mã tương quan/subdomain gắn với probe hoặc control.</p>
 */
public final class OobInteraction {

    /** Kiểu tương tác Collaborator. */
    public enum Kind {
        DNS,
        HTTP
    }

    private final String token;
    private final Kind kind;
    private final boolean hasExfilData;

    private OobInteraction(String token, Kind kind, boolean hasExfilData) {
        this.token = Objects.requireNonNull(token, "token");
        this.kind = Objects.requireNonNull(kind, "kind");
        this.hasExfilData = hasExfilData;
    }

    public static OobInteraction of(String token, Kind kind) {
        return new OobInteraction(token, kind, false);
    }

    public static OobInteraction withExfil(String token, Kind kind) {
        return new OobInteraction(token, kind, true);
    }

    public String token() {
        return token;
    }

    public Kind kind() {
        return kind;
    }

    public boolean hasExfilData() {
        return hasExfilData;
    }
}
