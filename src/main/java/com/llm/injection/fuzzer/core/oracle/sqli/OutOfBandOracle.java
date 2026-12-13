package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.ArrayList;
import java.util.List;

import com.llm.injection.fuzzer.core.oracle.OobInteraction;
import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle OUT-OF-BAND cho SQLi — tất định, không I/O.
 *
 * <p>Luật: chốt OOB khi có <b>≥1 callback tới Collaborator khớp token probe</b> và
 * <b>control sạch</b> (payload trơ/inert với token riêng không sinh callback nào). Oracle chỉ
 * <i>chấm</i> các interaction đã thu trong {@link OracleContext#oobInteractions()}; việc poll
 * Collaborator do controller ({@code ResponseAnalyzer}/{@code CollaboratorClient}) làm — oracle
 * không tự poll.</p>
 *
 * <p>Token lấy từ {@code ctx.attribute(}{@link #ATTR_PROBE_TOKEN}{@code )} và
 * {@code ctx.attribute(}{@link #ATTR_CONTROL_TOKEN}{@code )}.</p>
 */
public final class OutOfBandOracle implements Oracle {

    /** Key attribute: token Collaborator của probe (payload tấn công). */
    public static final String ATTR_PROBE_TOKEN = "oob.probeToken";
    /** Key attribute: token Collaborator của control inert (payload trơ). */
    public static final String ATTR_CONTROL_TOKEN = "oob.controlToken";

    public static final String PROVEN = "OOB_CALLBACK_REPRODUCED";
    public static final String NO_PROBE_TOKEN = "OOB_NO_PROBE_TOKEN";
    public static final String NO_CONTROL_TOKEN = "OOB_NO_CONTROL_TOKEN";
    public static final String TOKENS_NOT_DISTINCT = "OOB_TOKENS_NOT_DISTINCT";
    public static final String NO_PROBE_CALLBACK = "OOB_NO_PROBE_CALLBACK";
    public static final String CONTROL_CALLBACK_PRESENT = "OOB_CONTROL_CALLBACK_PRESENT";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.OOB;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        String probeToken = ctx.attribute(ATTR_PROBE_TOKEN);
        String controlToken = ctx.attribute(ATTR_CONTROL_TOKEN);

        if (isBlank(probeToken)) {
            return Verdict.notProven(NO_PROBE_TOKEN);
        }
        if (isBlank(controlToken)) {
            return Verdict.notProven(NO_CONTROL_TOKEN);
        }
        if (probeToken.equals(controlToken)) {
            return Verdict.notProven(TOKENS_NOT_DISTINCT);
        }

        int probeHits = 0;
        boolean probeExfil = false;
        int controlHits = 0;
        for (OobInteraction interaction : ctx.oobInteractions()) {
            if (probeToken.equals(interaction.token())) {
                probeHits++;
                probeExfil = probeExfil || interaction.hasExfilData();
            } else if (controlToken.equals(interaction.token())) {
                controlHits++;
            }
        }

        // Control phải sạch (OOB_CONTROL_PASSED) — kiểm trước để callback do echo/token lẫn không thành proof.
        if (controlHits > 0) {
            return Verdict.notProven(CONTROL_CALLBACK_PRESENT);
        }
        if (probeHits == 0) {
            return Verdict.notProven(NO_PROBE_CALLBACK);
        }

        List<String> evidence = new ArrayList<>();
        evidence.add("OOB_CONTROL_PASSED");
        evidence.add("OOB_CALLBACK_MATCH");
        evidence.add("probeToken=" + probeToken);
        evidence.add("callbacks=" + probeHits);
        if (probeExfil) {
            evidence.add("OOB_EXFIL_DATA");
        }
        return Verdict.proven(VulnType.SQLI, Technique.OOB, PROVEN, evidence);
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
