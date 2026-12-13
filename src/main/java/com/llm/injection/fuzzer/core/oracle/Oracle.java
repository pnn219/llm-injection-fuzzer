package com.llm.injection.fuzzer.core.oracle;

import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Bộ phán xét (judgment).
 *
 * <p>Thuần tất định, không I/O, <b>không phải tool LLM</b>:
 * {@code ResponseAnalyzer} (controller) gọi {@link #judge} trên response đã thu; LLM chỉ
 * đọc {@link Verdict}.</p>
 */
public interface Oracle {

    /** Loại lỗ hổng oracle này phụ trách. */
    VulnType vulnType();

    /** Kỹ thuật oracle này chứng minh. */
    Technique technique();

    /** Chấm ngữ cảnh đã thu → verdict (proven + bằng chứng, hoặc not-proven + lý do). */
    Verdict judge(OracleContext ctx);
}
