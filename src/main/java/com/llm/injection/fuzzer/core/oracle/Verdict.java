package com.llm.injection.fuzzer.core.oracle;

import java.util.List;
import java.util.Objects;

import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Kết luận của oracle: có đúng lỗ hổng không + bằng chứng tái lập.
 *
 * <p>Bất biến. {@code reasonCode} là mã máy-đọc giải thích vì sao proven/not-proven;
 * {@code evidence} là các mẩu bằng chứng tái lập (ví dụ chữ ký lỗi khớp). LLM chỉ
 * <i>đọc</i> verdict, không tạo ra nó.</p>
 */
public final class Verdict {

    private final boolean proven;
    private final VulnType vulnType;
    private final Technique technique;
    private final String reasonCode;
    private final List<String> evidence;

    private Verdict(boolean proven, VulnType vulnType, Technique technique,
            String reasonCode, List<String> evidence) {
        this.proven = proven;
        this.vulnType = vulnType;
        this.technique = technique;
        this.reasonCode = requireText(reasonCode);
        this.evidence = List.copyOf(evidence);
    }

    /** Không chứng minh được; {@code reasonCode} nêu lý do. */
    public static Verdict notProven(String reasonCode) {
        return new Verdict(false, null, null, reasonCode, List.of());
    }

    /** Chứng minh được: bắt buộc có vulnType, technique và ít nhất một mẩu bằng chứng. */
    public static Verdict proven(VulnType vulnType, Technique technique,
            String reasonCode, List<String> evidence) {
        Objects.requireNonNull(vulnType, "vulnType");
        Objects.requireNonNull(technique, "technique");
        if (evidence == null || evidence.isEmpty()) {
            throw new IllegalArgumentException("proven verdict requires reproducible evidence");
        }
        return new Verdict(true, vulnType, technique, reasonCode, evidence);
    }

    public boolean proven() {
        return proven;
    }

    /** null khi not-proven. */
    public VulnType vulnType() {
        return vulnType;
    }

    /** null khi not-proven. */
    public Technique technique() {
        return technique;
    }

    public String reasonCode() {
        return reasonCode;
    }

    public List<String> evidence() {
        return evidence;
    }

    private static String requireText(String value) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("reasonCode must be non-empty");
        }
        return value;
    }
}
