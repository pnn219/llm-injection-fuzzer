package com.llm.injection.fuzzer.core.tools;

import java.util.Objects;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.core.controller.ScopeSafetyGuard;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.util.CancellationToken;

/**
 * DI cho tool executor: cửa mạng, bộ chèn payload, request
 * nền + param mục tiêu, gác scope/safety, số lần lặp Confirm (R), cờ hủy.
 *
 * <p>Bất biến; dựng qua {@link Builder}. {@code scopeGuard}/{@code cancellation} có thể null (bỏ
 * kiểm/không hủy).</p>
 */
public final class ToolContext {

    private final BurpHttpExecutor executor;
    private final RequestMutator mutator;
    private final HttpRequest baseRequest;
    private final ParamTarget target;
    private final ScopeSafetyGuard scopeGuard;
    private final int confirmRepeats;
    private final int maxConcurrency;
    private final CancellationToken cancellation;
    private final com.llm.injection.fuzzer.core.task.AttemptSink attemptSink; // nullable
    private final java.util.function.IntSupplier requestsRemaining; // nullable — trần cứng còn lại (budget)

    private ToolContext(Builder b) {
        this.executor = Objects.requireNonNull(b.executor, "executor");
        this.mutator = Objects.requireNonNull(b.mutator, "mutator");
        this.baseRequest = Objects.requireNonNull(b.baseRequest, "baseRequest");
        this.target = Objects.requireNonNull(b.target, "target");
        this.scopeGuard = b.scopeGuard;
        if (b.confirmRepeats <= 0) {
            throw new IllegalArgumentException("confirmRepeats must be > 0");
        }
        this.confirmRepeats = b.confirmRepeats;
        this.maxConcurrency = Math.max(1, b.maxConcurrency);
        this.cancellation = b.cancellation;
        this.attemptSink = b.attemptSink;
        this.requestsRemaining = b.requestsRemaining;
    }

    /** Số request còn trong trần cứng (−1 = không rõ/không giới hạn) — để Probe cap seed, không vượt budget. */
    public int requestsRemaining() {
        return requestsRemaining == null ? -1 : requestsRemaining.getAsInt();
    }

    public static Builder builder() {
        return new Builder();
    }

    public BurpHttpExecutor executor() {
        return executor;
    }

    public RequestMutator mutator() {
        return mutator;
    }

    public HttpRequest baseRequest() {
        return baseRequest;
    }

    public ParamTarget target() {
        return target;
    }

    /** null nếu không gác scope/safety. */
    public ScopeSafetyGuard scopeGuard() {
        return scopeGuard;
    }

    public int confirmRepeats() {
        return confirmRepeats;
    }

    public int maxConcurrency() {
        return maxConcurrency;
    }

    /** null nếu không thu attempt (test headless). */
    public com.llm.injection.fuzzer.core.task.AttemptSink attemptSink() {
        return attemptSink;
    }

    /** null nếu không có cờ hủy. */
    public CancellationToken cancellation() {
        return cancellation;
    }

    public boolean cancelled() {
        return cancellation != null && cancellation.isCancelled();
    }

    public static final class Builder {
        private BurpHttpExecutor executor;
        private RequestMutator mutator = new MontoyaRequestMutator();
        private HttpRequest baseRequest;
        private ParamTarget target;
        private ScopeSafetyGuard scopeGuard;
        private int confirmRepeats = 5;
        private int maxConcurrency = 8;
        private CancellationToken cancellation;
        private com.llm.injection.fuzzer.core.task.AttemptSink attemptSink;
        private java.util.function.IntSupplier requestsRemaining;

        public Builder executor(BurpHttpExecutor e) {
            this.executor = e;
            return this;
        }

        public Builder mutator(RequestMutator m) {
            this.mutator = m;
            return this;
        }

        public Builder baseRequest(HttpRequest r) {
            this.baseRequest = r;
            return this;
        }

        public Builder target(ParamTarget t) {
            this.target = t;
            return this;
        }

        public Builder scopeGuard(ScopeSafetyGuard g) {
            this.scopeGuard = g;
            return this;
        }

        public Builder confirmRepeats(int r) {
            this.confirmRepeats = r;
            return this;
        }

        public Builder maxConcurrency(int n) {
            this.maxConcurrency = n;
            return this;
        }

        public Builder attemptSink(com.llm.injection.fuzzer.core.task.AttemptSink s) {
            this.attemptSink = s;
            return this;
        }

        public Builder cancellation(CancellationToken c) {
            this.cancellation = c;
            return this;
        }

        public Builder requestsRemaining(java.util.function.IntSupplier s) {
            this.requestsRemaining = s;
            return this;
        }

        public ToolContext build() {
            return new ToolContext(this);
        }
    }
}
