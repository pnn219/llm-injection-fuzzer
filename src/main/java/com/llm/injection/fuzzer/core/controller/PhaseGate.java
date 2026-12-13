package com.llm.injection.fuzzer.core.controller;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Tool-gating theo pha — mỗi pha chỉ mở đúng tập tool LLM hợp lệ.
 *
 * <p>Thuần, bất biến. Đúng 3 tool LLM: {@code fuzz_params} (Probe), {@code send_request}
 * (Adapt), {@code confirm} (Confirm). Các pha suy luận (Select/Interpret/Decide/Report) và Recon
 * không mở tool nào. {@code get_baseline}/{@code recall}/{@code record_finding} do controller tự
 * chạy, không qua gate.</p>
 */
public final class PhaseGate {

    public static final String FUZZ_PARAMS = "fuzz_params";
    public static final String SEND_REQUEST = "send_request";
    public static final String CONFIRM = "confirm";

    private static final Map<Phase, Set<String>> ALLOWED = Map.of(
            Phase.RECON, Set.of(),
            Phase.SELECT, Set.of(),
            Phase.PROBE, Set.of(FUZZ_PARAMS),
            Phase.INTERPRET, Set.of(),
            Phase.ADAPT, Set.of(SEND_REQUEST),
            Phase.CONFIRM, Set.of(CONFIRM),
            Phase.DECIDE, Set.of(),
            Phase.REPORT, Set.of());

    /** Tập tool LLM hợp lệ của pha (có thể rỗng). */
    public Set<String> allowedTools(Phase phase) {
        Objects.requireNonNull(phase, "phase");
        return ALLOWED.getOrDefault(phase, Set.of());
    }

    /** Tool có được phép gọi ở pha này không. */
    public boolean isAllowed(Phase phase, String tool) {
        return allowedTools(phase).contains(tool);
    }
}
