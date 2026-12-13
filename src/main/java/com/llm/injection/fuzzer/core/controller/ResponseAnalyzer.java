package com.llm.injection.fuzzer.core.controller;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.OracleRegistry;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.Dbms;
import com.llm.injection.fuzzer.model.Evidence;
import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.model.Payload;
import com.llm.injection.fuzzer.model.Severity;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Controller chạy Oracle trên response đã thu.
 *
 * <p>Thuần, không I/O, <b>không phải tool LLM</b>: chọn oracle đúng trong
 * {@link OracleRegistry} rồi gọi {@code judge}; LLM chỉ đọc {@link Verdict}. Cũng cung cấp
 * {@link #toFinding} để controller dựng {@link Finding} khi oracle chốt (record_finding).</p>
 */
public final class ResponseAnalyzer {

    /** Mức mặc định cho finding SQLi đã xác nhận (chỉ để sắp ưu tiên, không phải căn cứ chốt). */
    public static final Severity DEFAULT_SQLI_SEVERITY = Severity.HIGH;

    /**
     * Severity theo kỹ thuật (bám CVSS/OWASP, chỉ để xếp ưu tiên — oracle vẫn là căn cứ chốt):
     * <ul>
     *   <li><b>AUTH</b> (bỏ qua xác thực) + <b>STACKED</b> (multi-statement → sửa/xoá dữ liệu, tiềm năng
     *       command-exec) → <b>CRITICAL</b>: không chỉ đọc mà phá vỡ kiểm soát/toàn vẹn;</li>
     *   <li>còn lại (error/boolean/time/union/inline/oob — trích xuất dữ liệu in-band/blind) → <b>HIGH</b>.</li>
     * </ul>
     * Mọi SQLi confirmed tối thiểu HIGH (không hạ xuống Medium/Low).
     */
    public static Severity severityFor(Technique technique) {
        if (technique == Technique.AUTH || technique == Technique.STACKED) {
            return Severity.CRITICAL;
        }
        return Severity.HIGH;
    }

    private final OracleRegistry registry;

    public ResponseAnalyzer(OracleRegistry registry) {
        this.registry = Objects.requireNonNull(registry, "registry");
    }

    /** Chạy oracle đúng (loại, kỹ thuật) trên ctx; not-proven nếu không có oracle tương ứng. */
    public Verdict analyze(VulnType vulnType, Technique technique, OracleContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        Optional<Oracle> oracle = registry.oracle(vulnType, technique);
        if (oracle.isEmpty()) {
            return Verdict.notProven("NO_ORACLE_FOR_" + vulnType + "_" + technique);
        }
        return oracle.get().judge(ctx);
    }

    /** Chạy mọi oracle của loại, trả verdict theo thứ tự đăng ký. */
    public List<Verdict> analyzeAll(VulnType vulnType, OracleContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        List<Verdict> verdicts = new ArrayList<>();
        for (Oracle oracle : registry.oraclesFor(vulnType)) {
            verdicts.add(oracle.judge(ctx));
        }
        return verdicts;
    }

    /** Verdict proven đầu tiên trong các oracle của loại (nếu có) — dừng ngay khi chốt. */
    public Optional<Verdict> firstProven(VulnType vulnType, OracleContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        for (Oracle oracle : registry.oraclesFor(vulnType)) {
            Verdict v = oracle.judge(ctx);
            if (v.proven()) {
                return Optional.of(v);
            }
        }
        return Optional.empty();
    }

    /**
     * Dựng {@link Finding} từ một verdict đã proven (controller gọi khi record_finding). Ánh xạ
     * {@code reasonCode}+{@code evidence} của verdict sang {@link Evidence}.
     */
    public static Finding toFinding(Verdict verdict, ParamTarget target, Payload payload,
            Dbms dbms, Severity severity, List<String> tacticSteps) {
        return toFinding(verdict, target, payload, dbms, severity, tacticSteps, List.of());
    }

    /**
     * Như trên nhưng thêm {@code extraSignals} vào evidence (vd cặp payload TRUE/FALSE đã chốt bug) để
     * báo cáo/Memory nêu rõ payload xác nhận — giữ reasonCode gốc của oracle.
     */
    public static Finding toFinding(Verdict verdict, ParamTarget target, Payload payload,
            Dbms dbms, Severity severity, List<String> tacticSteps, List<String> extraSignals) {
        Objects.requireNonNull(verdict, "verdict");
        if (!verdict.proven()) {
            throw new IllegalArgumentException("verdict not proven, cannot build Finding");
        }
        List<String> signals = new java.util.ArrayList<>(verdict.evidence());
        if (extraSignals != null) {
            signals.addAll(extraSignals);
        }
        return Finding.builder()
                .vulnType(verdict.vulnType())
                .technique(verdict.technique())
                .dbms(dbms)
                .target(target)
                .payload(payload)
                .evidence(Evidence.of(verdict.reasonCode(), signals))
                .severity(severity)
                .tacticSteps(tacticSteps)
                .build();
    }
}
