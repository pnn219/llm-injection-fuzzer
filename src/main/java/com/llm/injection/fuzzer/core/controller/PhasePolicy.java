package com.llm.injection.fuzzer.core.controller;

import java.util.Objects;

import com.llm.injection.fuzzer.model.Decision;

/**
 * Điều kiện "pha xong" + chuyển pha + trần mềm K. Thuần, không I/O.
 *
 * <p>Phân loại pha: <b>action</b> (Probe/Adapt/Confirm) xong theo cơ học (tool/oracle);
 * <b>decision gate</b> (Select/Interpret/Decide/Report) xong khi có JSON hợp lệ. K = số bước Adapt
 * tối đa cho một param, hết K chưa chốt → pivot (về Decide). Trần cứng (BudgetGuard) vẫn ghi đè.</p>
 */
public final class PhasePolicy {

    /** K mặc định — số bước Adapt tối đa cho một param. */
    public static final int DEFAULT_MAX_ADAPT_STEPS = 3;

    /** Tín hiệu LLM đọc ở Interpret. */
    public enum InterpretSignal {
        STRONG,
        WEAK,
        NONE
    }

    private final int maxAdaptSteps;
    private int adaptSteps;

    public PhasePolicy() {
        this(DEFAULT_MAX_ADAPT_STEPS);
    }

    public PhasePolicy(int maxAdaptSteps) {
        if (maxAdaptSteps <= 0) {
            throw new IllegalArgumentException("maxAdaptSteps must be > 0");
        }
        this.maxAdaptSteps = maxAdaptSteps;
    }

    /** Pha action (xong theo cơ học: tool trả kết quả / oracle cho verdict). */
    public static boolean isActionPhase(Phase phase) {
        return phase == Phase.PROBE || phase == Phase.ADAPT || phase == Phase.CONFIRM;
    }

    /** Pha decision gate (xong khi có JSON hợp lệ; hỏng → re-prompt N rồi fallback). */
    public static boolean isDecisionGate(Phase phase) {
        return phase == Phase.SELECT || phase == Phase.INTERPRET
                || phase == Phase.DECIDE || phase == Phase.REPORT;
    }

    // --- Trần mềm K cho Adapt ---

    public void noteAdaptStep() {
        adaptSteps++;
    }

    public boolean adaptBudgetExhausted() {
        return adaptSteps >= maxAdaptSteps;
    }

    public int adaptSteps() {
        return adaptSteps;
    }

    /** Reset khi pivot sang param khác / bắt đầu param mới. */
    public void resetAdapt() {
        adaptSteps = 0;
    }

    // --- Chuyển pha (FSM) ---

    /** Recon: trúng memory (signature + payload đã chốt) → Confirm thẳng; không → Select. */
    public Phase afterRecon(boolean memoryHit) {
        return memoryHit ? Phase.CONFIRM : Phase.SELECT;
    }

    public Phase afterSelect() {
        return Phase.PROBE;
    }

    public Phase afterProbe() {
        return Phase.INTERPRET;
    }

    /** Interpret: mạnh → Confirm, yếu → Adapt, không → Decide. */
    public Phase afterInterpret(InterpretSignal signal) {
        Objects.requireNonNull(signal, "signal");
        switch (signal) {
            case STRONG:
                return Phase.CONFIRM;
            case WEAK:
                return Phase.ADAPT;
            case NONE:
            default:
                return Phase.DECIDE;
        }
    }

    /**
     * Adapt (vòng lặp có ngân sách): đủ cơ sở → Confirm; chưa đủ mà hết K hoặc bế tắc → Decide;
     * còn lại → Adapt (lặp). Gọi {@link #noteAdaptStep()} trước mỗi lần đánh giá.
     */
    public Phase afterAdapt(boolean enoughToConfirm, boolean deadlock) {
        if (enoughToConfirm) {
            return Phase.CONFIRM;
        }
        if (deadlock || adaptBudgetExhausted()) {
            return Phase.DECIDE;
        }
        return Phase.ADAPT;
    }

    /** Confirm: dù oracle chốt (record_finding) hay không, đều rẽ về Decide. */
    public Phase afterConfirm(boolean oracleProven) {
        return Phase.DECIDE;
    }

    /** Decide: continue/pivot → Select (param khác, còn trần); stop → Report. */
    public Phase afterDecide(Decision.Kind decision) {
        Objects.requireNonNull(decision, "decision");
        return decision == Decision.Kind.STOP ? Phase.REPORT : Phase.SELECT;
    }
}
