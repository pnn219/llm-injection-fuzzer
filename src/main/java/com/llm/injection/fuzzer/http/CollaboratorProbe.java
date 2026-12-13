package com.llm.injection.fuzzer.http;

import java.util.Objects;

/**
 * Một probe OOB vừa sinh: {@code domain} để nhúng vào payload SQL, và {@code token} (InteractionId)
 * để khớp interaction thu được sau này (dùng làm probe/control token cho {@code OutOfBandOracle}).
 */
public final class CollaboratorProbe {

    private final String domain;
    private final String token;

    public CollaboratorProbe(String domain, String token) {
        this.domain = Objects.requireNonNull(domain, "domain");
        this.token = Objects.requireNonNull(token, "token");
    }

    /** Domain Collaborator để nhúng (vd {@code abc123.oastify.com}). */
    public String domain() {
        return domain;
    }

    /** InteractionId tương quan — khớp với {@code OobInteraction.token()}. */
    public String token() {
        return token;
    }
}
