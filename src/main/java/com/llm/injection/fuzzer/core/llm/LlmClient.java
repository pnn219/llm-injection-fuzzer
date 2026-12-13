package com.llm.injection.fuzzer.core.llm;

/**
 * Cổng gọi LLM qua REST (function-calling); hiện thực thật ở
 * {@code provider/GenericRestLlmClient}. Không fine-tune.
 *
 * <p>Một lời gọi = một lượt hỏi-đáp. Mọi điều phối vòng lặp do controller giữ; {@code PhaseReasoner}
 * chỉ một lượt. Test headless bằng client giả.</p>
 */
public interface LlmClient {

    LlmResponse complete(LlmRequest request);
}
