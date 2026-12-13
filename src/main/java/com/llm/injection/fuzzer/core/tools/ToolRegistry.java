package com.llm.injection.fuzzer.core.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.llm.injection.fuzzer.core.controller.Phase;
import com.llm.injection.fuzzer.core.controller.PhaseGate;

/**
 * Sổ đăng ký tool executor: map tên→tool, và <b>chỉ trả
 * tool mà {@link PhaseGate} cho phép ở pha hiện tại</b> (tool-gating).
 *
 * <p>{@code BaselineRunner} không ở đây (controller gọi trực tiếp, không phải tool LLM).
 * {@code FuzzParamsTool} thêm sau (cần seed-catalog loader).</p>
 */
public final class ToolRegistry {

    private final PhaseGate gate;
    private final Map<String, Tool> tools;

    public ToolRegistry(PhaseGate gate, List<Tool> tools) {
        this.gate = Objects.requireNonNull(gate, "gate");
        Map<String, Tool> map = new LinkedHashMap<>();
        for (Tool t : tools) {
            map.put(t.name(), t);
        }
        this.tools = Map.copyOf(map);
    }

    /** Registry mặc định: 3 tool LLM (FuzzParams dùng seed catalog cục bộ). */
    public static ToolRegistry defaults(PhaseGate gate) {
        return new ToolRegistry(gate, List.of(
                new FuzzParamsTool(SeedCatalog.load()),
                new SendRequestTool(),
                new ConfirmTool()));
    }

    /** Tool theo tên nếu PhaseGate cho phép ở pha này; rỗng nếu bị gate chặn hoặc chưa đăng ký. */
    public Optional<Tool> toolFor(Phase phase, String name) {
        if (!gate.isAllowed(phase, name)) {
            return Optional.empty();
        }
        return Optional.ofNullable(tools.get(name));
    }

    public Set<String> names() {
        return tools.keySet();
    }
}
