package com.llm.injection.fuzzer.core.llm;

import java.util.Map;
import java.util.Objects;

import com.llm.injection.fuzzer.core.controller.PhaseGate;

/**
 * Schema function-calling cho một tool hợp lệ của pha.
 * Mô tả ngắn + JSON-schema tham số; khớp prompt ở {@code resources/prompts/*.txt} và quyết định.
 * Thuần, bất biến.
 */
public final class FunctionSchema {

    private final String name;
    private final String description;
    private final String parametersJson;

    public FunctionSchema(String name, String description, String parametersJson) {
        this.name = Objects.requireNonNull(name, "name");
        this.description = Objects.requireNonNull(description, "description");
        this.parametersJson = Objects.requireNonNull(parametersJson, "parametersJson");
    }

    private static final Map<String, FunctionSchema> TOOLS = Map.of(
            PhaseGate.FUZZ_PARAMS, new FunctionSchema(
                    PhaseGate.FUZZ_PARAMS,
                    "Probe a parameter in parallel with local seed payload groups (controller renders payloads).",
                    "{\"type\":\"object\",\"properties\":{"
                            + "\"param\":{\"type\":\"string\"},"
                            + "\"seed_groups\":{\"type\":\"array\",\"items\":{\"enum\":[\"error\",\"boolean\",\"time\",\"union\",\"oob\"]}}"
                            + "},\"required\":[\"param\",\"seed_groups\"]}"),
            PhaseGate.SEND_REQUEST, new FunctionSchema(
                    PhaseGate.SEND_REQUEST,
                    "Send one self-generated adapted payload plus its paired control so the oracle can judge a differential.",
                    "{\"type\":\"object\",\"properties\":{"
                            + "\"technique\":{\"enum\":[\"error\",\"boolean\",\"time\",\"union\",\"inline\",\"stacked\",\"oob\",\"auth\"]},"
                            + "\"dbms\":{\"enum\":[\"mysql\",\"postgresql\",\"mssql\",\"oracle\",\"sqlite\",\"unknown\"]},"
                            + "\"trigger_payload\":{\"type\":\"string\"},"
                            + "\"control_payload\":{\"type\":\"string\"},"
                            + "\"union_marker\":{\"type\":\"string\"},"
                            + "\"transforms\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},"
                            + "\"rationale\":{\"type\":\"string\"}"
                            + "},\"required\":[\"technique\",\"trigger_payload\",\"control_payload\"]}"),
            PhaseGate.CONFIRM, new FunctionSchema(
                    PhaseGate.CONFIRM,
                    "Run the confirmation procedure (controller repeats R times; oracle decides consistency).",
                    "{\"type\":\"object\",\"properties\":{"
                            + "\"technique\":{\"enum\":[\"error\",\"boolean\",\"time\",\"union\",\"inline\",\"stacked\",\"oob\",\"auth\"]},"
                            + "\"trigger_payload\":{\"type\":\"string\"},"
                            + "\"control_payload\":{\"type\":\"string\"},"
                            + "\"union_marker\":{\"type\":\"string\"},"
                            + "\"transforms\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}"
                            + "},\"required\":[\"technique\",\"trigger_payload\",\"control_payload\"]}"));

    /** Schema của tool theo tên (1 trong 3 tool LLM); null nếu không phải tool hợp lệ. */
    public static FunctionSchema forTool(String toolName) {
        return TOOLS.get(toolName);
    }

    public String name() {
        return name;
    }

    public String description() {
        return description;
    }

    public String parametersJson() {
        return parametersJson;
    }
}
