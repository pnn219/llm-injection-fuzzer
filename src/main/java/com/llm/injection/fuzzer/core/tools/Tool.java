package com.llm.injection.fuzzer.core.tools;

/**
 * Tool executor — code chạy side-effect theo yêu cầu LLM.
 * Gửi HTTP qua {@code BurpHttpExecutor}, trả {@link ToolResult}; <b>không phán</b> lỗ hổng (oracle chốt).
 *
 * <p>{@code name} là 1 trong 3 tool LLM ({@code fuzz_params}/{@code send_request}/{@code confirm}).
 * {@code argsJson} là tham số do LLM phát (ToolCall).</p>
 */
public interface Tool {

    String name();

    ToolResult execute(String argsJson, ToolContext ctx);
}
