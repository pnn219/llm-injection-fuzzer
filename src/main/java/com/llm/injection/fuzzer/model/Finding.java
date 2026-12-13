package com.llm.injection.fuzzer.model;

import java.util.List;
import java.util.Objects;

/**
 * Kết quả đã được oracle chốt. Chỉ tạo khi oracle ở pha Confirm
 * thành công — do đó Finding luôn là một xác nhận hợp lệ.
 *
 * <p>Bất biến. Gồm: loại/kỹ thuật/DBMS, tham số mục tiêu, payload hiệu quả, bằng chứng tái lập,
 * mức ưu tiên, các bước chiến thuật, và thời điểm tạo. Trường persistence bổ sung (outcome…) do
 * {@code memory/FindingRecord} xử lý khi lưu.</p>
 */
public final class Finding {

    private final VulnType vulnType;
    private final Technique technique;
    private final Dbms dbms;
    private final ParamTarget target;
    private final Payload payload;
    private final Evidence evidence;
    private final Severity severity;
    private final List<String> tacticSteps;
    private final long createdAtEpochMs;

    private Finding(Builder b) {
        this.vulnType = Objects.requireNonNull(b.vulnType, "vulnType");
        this.technique = Objects.requireNonNull(b.technique, "technique");
        this.dbms = b.dbms == null ? Dbms.UNKNOWN : b.dbms;
        this.target = Objects.requireNonNull(b.target, "target");
        this.payload = Objects.requireNonNull(b.payload, "payload");
        this.evidence = Objects.requireNonNull(b.evidence, "evidence");
        this.severity = Objects.requireNonNull(b.severity, "severity");
        this.tacticSteps = List.copyOf(b.tacticSteps);
        this.createdAtEpochMs = b.createdAtEpochMs;
    }

    public static Builder builder() {
        return new Builder();
    }

    public VulnType vulnType() {
        return vulnType;
    }

    public Technique technique() {
        return technique;
    }

    public Dbms dbms() {
        return dbms;
    }

    public ParamTarget target() {
        return target;
    }

    public Payload payload() {
        return payload;
    }

    public Evidence evidence() {
        return evidence;
    }

    public Severity severity() {
        return severity;
    }

    public List<String> tacticSteps() {
        return tacticSteps;
    }

    public long createdAtEpochMs() {
        return createdAtEpochMs;
    }

    /** Builder — nhiều trường, bắt buộc vulnType/technique/target/payload/evidence/severity. */
    public static final class Builder {
        private VulnType vulnType;
        private Technique technique;
        private Dbms dbms = Dbms.UNKNOWN;
        private ParamTarget target;
        private Payload payload;
        private Evidence evidence;
        private Severity severity;
        private List<String> tacticSteps = List.of();
        private long createdAtEpochMs = System.currentTimeMillis();

        public Builder vulnType(VulnType v) {
            this.vulnType = v;
            return this;
        }

        public Builder technique(Technique t) {
            this.technique = t;
            return this;
        }

        public Builder dbms(Dbms d) {
            this.dbms = d;
            return this;
        }

        public Builder target(ParamTarget t) {
            this.target = t;
            return this;
        }

        public Builder payload(Payload p) {
            this.payload = p;
            return this;
        }

        public Builder evidence(Evidence e) {
            this.evidence = e;
            return this;
        }

        public Builder severity(Severity s) {
            this.severity = s;
            return this;
        }

        public Builder tacticSteps(List<String> steps) {
            this.tacticSteps = steps == null ? List.of() : steps;
            return this;
        }

        public Builder createdAtEpochMs(long epochMs) {
            this.createdAtEpochMs = epochMs;
            return this;
        }

        public Finding build() {
            return new Finding(this);
        }
    }
}
