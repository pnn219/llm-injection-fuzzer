package com.llm.injection.fuzzer.core.oracle;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.llm.injection.fuzzer.core.oracle.sqli.AuthBypassOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.BooleanBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.ErrorBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.InlineQueryOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.OutOfBandOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.StackedQueryOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.TimeBasedOracle;
import com.llm.injection.fuzzer.core.oracle.sqli.UnionBasedOracle;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Sổ đăng ký oracle theo {@link VulnType} (mở rộng XSS/cmdi/SSTI sau).
 *
 * <p>Bất biến sau khi tạo. Controller ({@code ResponseAnalyzer}) dùng để lấy đúng oracle cần chạy
 * theo loại lỗ hổng/kỹ thuật. Không I/O, không phải tool LLM.</p>
 */
public final class OracleRegistry {

    private final Map<VulnType, List<Oracle>> byType;

    private OracleRegistry(Map<VulnType, List<Oracle>> byType) {
        Map<VulnType, List<Oracle>> copy = new LinkedHashMap<>();
        for (Map.Entry<VulnType, List<Oracle>> e : byType.entrySet()) {
            copy.put(e.getKey(), List.copyOf(e.getValue()));
        }
        this.byType = Map.copyOf(copy);
    }

    /** Tạo registry từ danh sách oracle, gom theo {@link Oracle#vulnType()} giữ nguyên thứ tự đăng ký. */
    public static OracleRegistry of(List<Oracle> oracles) {
        Map<VulnType, List<Oracle>> grouped = new LinkedHashMap<>();
        for (Oracle oracle : oracles) {
            Objects.requireNonNull(oracle, "oracle");
            grouped.computeIfAbsent(oracle.vulnType(), k -> new ArrayList<>()).add(oracle);
        }
        return new OracleRegistry(grouped);
    }

    /** Registry mặc định SQLi: in-band (Error/Boolean/Time/Union/Inline/Stacked) + OutOfBand + Auth. */
    public static OracleRegistry defaultSqli() {
        return of(List.of(
                new ErrorBasedOracle(),
                new BooleanBasedOracle(),
                new TimeBasedOracle(),
                new UnionBasedOracle(),
                new InlineQueryOracle(),
                new StackedQueryOracle(),
                new OutOfBandOracle(),
                new AuthBypassOracle()));
    }

    /** Các oracle của một loại lỗ hổng theo thứ tự đăng ký (rỗng nếu chưa có). */
    public List<Oracle> oraclesFor(VulnType vulnType) {
        return byType.getOrDefault(vulnType, List.of());
    }

    /** Oracle đúng (loại, kỹ thuật) nếu có đăng ký. */
    public Optional<Oracle> oracle(VulnType vulnType, Technique technique) {
        for (Oracle oracle : oraclesFor(vulnType)) {
            if (oracle.technique() == technique) {
                return Optional.of(oracle);
            }
        }
        return Optional.empty();
    }

    /** Các loại lỗ hổng đã đăng ký. */
    public Set<VulnType> vulnTypes() {
        return byType.keySet();
    }
}
