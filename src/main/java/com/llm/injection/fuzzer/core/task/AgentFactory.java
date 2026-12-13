package com.llm.injection.fuzzer.core.task;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.config.ExtensionConfig;
import com.llm.injection.fuzzer.core.controller.BudgetGuard;
import com.llm.injection.fuzzer.core.controller.PhaseGate;
import com.llm.injection.fuzzer.core.controller.PhasePolicy;
import com.llm.injection.fuzzer.core.controller.ResponseAnalyzer;
import com.llm.injection.fuzzer.core.controller.ScopeSafetyGuard;
import com.llm.injection.fuzzer.core.controller.TokenAccountant;
import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.core.llm.LlmClient;
import com.llm.injection.fuzzer.core.llm.PhaseReasoner;
import com.llm.injection.fuzzer.core.llm.PromptBuilder;
import com.llm.injection.fuzzer.core.oracle.OracleRegistry;
import com.llm.injection.fuzzer.core.tools.MontoyaRequestMutator;
import com.llm.injection.fuzzer.core.tools.RequestMutator;
import com.llm.injection.fuzzer.core.tools.ToolContext;
import com.llm.injection.fuzzer.core.tools.ToolRegistry;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.memory.KnowledgeBase;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.model.RunProfile;
import com.llm.injection.fuzzer.session.LoginDetector;
import com.llm.injection.fuzzer.session.SessionManager;

/**
 * Ráp một {@link TaskController} đầy đủ từ {@link ExtensionConfig} + hạ tầng (doc: wiring per-task).
 * Dùng chung cho BurpExtension và test. {@link TokenAccountant} chia sẻ giữa PhaseReasoner (cộng token)
 * và BudgetGuard (trần token).
 */
public final class AgentFactory {

    private AgentFactory() {
    }

    /** Dùng {@link MontoyaRequestMutator} (chạy thật trong Burp), không OOB. */
    public static TaskController build(String taskId, ExtensionConfig config, BurpHttpExecutor executor,
            LlmClient llm, KnowledgeBase knowledgeBase, TaskEventBus events, ScopeSafetyGuard scopeGuard,
            HttpRequest baseRequest, ParamTarget target, RunProfile profile) {
        return build(taskId, config, executor, llm, knowledgeBase, events, scopeGuard,
                baseRequest, target, profile, new MontoyaRequestMutator(), null, null);
    }

    /**
     * Dùng {@link MontoyaRequestMutator} + kênh OOB (nullable). Khi có {@code oobChannel}, bật xác nhận
     * OOB qua {@link OobConfirmation} với cửa sổ poll từ {@code config}.
     */
    public static TaskController build(String taskId, ExtensionConfig config, BurpHttpExecutor executor,
            LlmClient llm, KnowledgeBase knowledgeBase, TaskEventBus events, ScopeSafetyGuard scopeGuard,
            HttpRequest baseRequest, ParamTarget target, RunProfile profile,
            OobConfirmation.OobChannel oobChannel) {
        return build(taskId, config, executor, llm, knowledgeBase, events, scopeGuard,
                baseRequest, target, profile, new MontoyaRequestMutator(), oobChannel, null);
    }

    /**
     * Như trên + {@code loginRequest} (nullable): nếu có, bật {@link SessionManager} để re-login khi
     * baseline trông đã đăng xuất. Dùng cho context menu khi người dùng đã "Set login request".
     */
    public static TaskController build(String taskId, ExtensionConfig config, BurpHttpExecutor executor,
            LlmClient llm, KnowledgeBase knowledgeBase, TaskEventBus events, ScopeSafetyGuard scopeGuard,
            HttpRequest baseRequest, ParamTarget target, RunProfile profile,
            OobConfirmation.OobChannel oobChannel, HttpRequest loginRequest) {
        return build(taskId, config, executor, llm, knowledgeBase, events, scopeGuard,
                baseRequest, target, profile, new MontoyaRequestMutator(), oobChannel, loginRequest);
    }

    /** Cho phép tiêm {@link RequestMutator} (fake khi test headless), không OOB. */
    public static TaskController build(String taskId, ExtensionConfig config, BurpHttpExecutor executor,
            LlmClient llm, KnowledgeBase knowledgeBase, TaskEventBus events, ScopeSafetyGuard scopeGuard,
            HttpRequest baseRequest, ParamTarget target, RunProfile profile, RequestMutator mutator) {
        return build(taskId, config, executor, llm, knowledgeBase, events, scopeGuard,
                baseRequest, target, profile, mutator, null, null);
    }

    /** Overload đầy đủ: tiêm {@link RequestMutator} + kênh OOB + login request (đều nullable). */
    public static TaskController build(String taskId, ExtensionConfig config, BurpHttpExecutor executor,
            LlmClient llm, KnowledgeBase knowledgeBase, TaskEventBus events, ScopeSafetyGuard scopeGuard,
            HttpRequest baseRequest, ParamTarget target, RunProfile profile, RequestMutator mutator,
            OobConfirmation.OobChannel oobChannel, HttpRequest loginRequest) {
        PhaseGate gate = new PhaseGate();
        TokenAccountant tokens = new TokenAccountant();
        PhaseReasoner reasoner = new PhaseReasoner(llm, new PromptBuilder(), gate, tokens, config.maxReprompts());
        ToolRegistry registry = ToolRegistry.defaults(gate);
        ResponseAnalyzer analyzer = new ResponseAnalyzer(OracleRegistry.defaultSqli());
        BudgetGuard budget = BudgetGuard.systemClock(config.budgetLimits(), tokens);
        PhasePolicy policy = new PhasePolicy(config.maxAdaptSteps());
        AttemptSink attemptSink = events == null ? null : new AttemptSink.Emitting(taskId, events);
        // Cờ hủy: Finish/Stop (TaskControl.stop) sẽ cancel → dispatcher/send dừng ngay request đang bay
        // (không chờ timeout 45-90s). Dùng chung cho ToolContext + controller để control() nối với stop().
        com.llm.injection.fuzzer.util.CancellationToken cancellation =
                com.llm.injection.fuzzer.util.CancellationToken.create();
        ToolContext ctx = ToolContext.builder()
                .executor(executor)
                .mutator(mutator)
                .baseRequest(baseRequest)
                .target(target)
                .scopeGuard(scopeGuard)
                .confirmRepeats(config.confirmRepeats())
                .maxConcurrency(config.maxConcurrency())
                .attemptSink(attemptSink)
                .requestsRemaining(budget::requestsRemaining) // Probe cap seed theo trần cứng còn lại
                .cancellation(cancellation)
                .build();
        OobConfirmation oob = oobChannel == null ? null
                : new OobConfirmation(oobChannel, config.oobPollWindowMs(), config.oobPollIntervalMs());
        SessionManager session = loginRequest == null ? null
                : new SessionManager(executor, loginRequest, LoginDetector.defaults());
        return new TaskController(taskId, reasoner, registry, analyzer, knowledgeBase, budget, policy,
                ctx, profile, events, oob, session)
                .autoSkip(config.autoSkipKnown())
                .cancellation(cancellation);
    }
}
