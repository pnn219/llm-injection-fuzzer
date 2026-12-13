package com.llm.injection.fuzzer.core.tools;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Lấy baseline ở pha Recon (controller gọi — <b>không phải tool LLM, không vào PhaseGate</b>).
 * Gửi request gốc (chưa payload) một lần → {@link ResponseView} làm mốc cho oracle.
 */
public final class BaselineRunner {

    private BaselineRunner() {
    }

    public static ResponseView capture(BurpHttpExecutor executor, HttpRequest baseRequest) {
        return executor.sendAsView(baseRequest);
    }
}
