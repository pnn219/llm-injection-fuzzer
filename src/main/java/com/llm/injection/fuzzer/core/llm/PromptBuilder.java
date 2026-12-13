package com.llm.injection.fuzzer.core.llm;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.llm.injection.fuzzer.core.controller.Phase;

/**
 * Ghép prompt per-pha: system prompt + hướng dẫn pha
 * ({@code resources/prompts/*.txt}, tiếng Anh) + task context.
 *
 * <p>Nạp template từ classpath, cache. Recon không có prompt (không gọi LLM).</p>
 */
public final class PromptBuilder {

    private static final Map<Phase, String> PHASE_FILE = Map.of(
            Phase.SELECT, "select.txt",
            Phase.PROBE, "probe.txt",
            Phase.INTERPRET, "interpret.txt",
            Phase.ADAPT, "adapt.txt",
            Phase.CONFIRM, "confirm.txt",
            Phase.DECIDE, "decide.txt",
            Phase.REPORT, "report.txt");

    private final Map<String, String> cache = new ConcurrentHashMap<>();

    public String systemPrompt() {
        return load("system.txt");
    }

    public String phaseInstruction(Phase phase) {
        String file = PHASE_FILE.get(phase);
        if (file == null) {
            throw new IllegalArgumentException("Phase has no LLM prompt: " + phase);
        }
        return load(file);
    }

    /** Ghép thành request: system + (hướng dẫn pha + task context), kèm tool schema (pha action). */
    public LlmRequest build(Phase phase, String taskContext, List<FunctionSchema> tools) {
        String user = phaseInstruction(phase) + "\n\n# Task context\n"
                + (taskContext == null ? "" : taskContext);
        return new LlmRequest(systemPrompt(), user, tools);
    }

    private String load(String file) {
        return cache.computeIfAbsent(file, PromptBuilder::read);
    }

    private static String read(String file) {
        String path = "/prompts/" + file;
        try (InputStream in = PromptBuilder.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("Missing prompt resource: " + path);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read prompt: " + path, e);
        }
    }
}
