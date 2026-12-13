package com.llm.injection.fuzzer.core.task;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.core.oracle.OobInteraction;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.sqli.OutOfBandOracle;
import com.llm.injection.fuzzer.core.tools.ToolContext;
import com.llm.injection.fuzzer.http.CollaboratorProbe;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Thủ tục xác nhận OUT-OF-BAND do <b>controller</b> chạy (oracle không tự poll).
 *
 * <p>Vì payload tự sinh không biết trước domain Collaborator phù du, controller cấp domain
 * qua placeholder: LLM đặt {@value #PLACEHOLDER} nơi cần domain tấn công, controller thay bằng domain
 * probe (ở trigger) và domain control (ở control), gửi qua {@link com.llm.injection.fuzzer.http.BurpHttpExecutor}
 * (cửa mạng duy nhất), rồi <b>poll</b> Collaborator trong cửa sổ cấu hình. Dựng {@link OracleContext}
 * với token probe/control + các interaction thu được để {@link OutOfBandOracle} chốt.</p>
 *
 * <p>Thuần về quyết định (oracle chốt); chỉ I/O là gửi/poll. Clock + sleeper tiêm được để test headless
 * (cửa sổ 0 ⇒ poll đúng một lần, không ngủ).</p>
 */
public final class OobConfirmation {

    /** Chỗ LLM đặt để controller thay bằng domain Collaborator. */
    public static final String PLACEHOLDER = "{{OOB}}";

    /** Kênh OOB (sinh probe + poll). {@code http/CollaboratorClient} hiện thực; test dùng fake. */
    public interface OobChannel {
        CollaboratorProbe generateProbe();

        List<OobInteraction> poll();
    }

    /** Tách để test không ngủ thật. */
    interface Sleeper {
        void sleep(long ms) throws InterruptedException;
    }

    private final OobChannel channel;
    private final long windowMs;
    private final long intervalMs;
    private final LongSupplier clock;
    private final Sleeper sleeper;

    public OobConfirmation(OobChannel channel, long windowMs, long intervalMs) {
        this(channel, windowMs, intervalMs, System::currentTimeMillis, Thread::sleep);
    }

    OobConfirmation(OobChannel channel, long windowMs, long intervalMs, LongSupplier clock, Sleeper sleeper) {
        this.channel = Objects.requireNonNull(channel, "channel");
        this.windowMs = windowMs;
        this.intervalMs = intervalMs;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
    }

    /**
     * Kết quả: ctx cho oracle + số request đã gửi (cho budget) + cờ bị chặn (scope/safety) + cặp
     * payload/response IN-BAND đã gửi (để controller ghi ATTEMPT → UI timeline hiện request OOB).
     */
    public static final class Result {
        private final OracleContext context;
        private final int requestsSent;
        private final boolean blocked;
        private final String triggerPayload;
        private final String controlPayload;
        private final ResponseView triggerView;
        private final ResponseView controlView;

        private Result(OracleContext context, int requestsSent, boolean blocked,
                String triggerPayload, String controlPayload,
                ResponseView triggerView, ResponseView controlView) {
            this.context = context;
            this.requestsSent = requestsSent;
            this.blocked = blocked;
            this.triggerPayload = triggerPayload;
            this.controlPayload = controlPayload;
            this.triggerView = triggerView;
            this.controlView = controlView;
        }

        static Result ran(OracleContext context, int requestsSent, String triggerPayload,
                String controlPayload, ResponseView triggerView, ResponseView controlView) {
            return new Result(context, requestsSent, false, triggerPayload, controlPayload,
                    triggerView, controlView);
        }

        static Result asBlocked() {
            return new Result(null, 0, true, "", "", null, null);
        }

        public OracleContext context() {
            return context;
        }

        public int requestsSent() {
            return requestsSent;
        }

        public boolean blocked() {
            return blocked;
        }

        /** Payload trigger đã render (đã thay {{OOB}} bằng domain Collaborator) — dựng lại request thô cho UI. */
        public String triggerPayload() {
            return triggerPayload;
        }

        public String controlPayload() {
            return controlPayload;
        }

        /** Response in-band của request trigger (oracle bỏ qua, nhưng UI vẫn hiện để người dùng xem). */
        public ResponseView triggerView() {
            return triggerView;
        }

        public ResponseView controlView() {
            return controlView;
        }
    }

    /**
     * Sinh probe + control, thay {@value #PLACEHOLDER}, gửi cặp, poll trong cửa sổ, dựng ctx OOB.
     * Trả {@link Result#blocked()} nếu scope/safety chặn (không gửi gì).
     */
    public Result run(ToolContext ctx, ResponseView baseline, String triggerTemplate, String controlTemplate) {
        CollaboratorProbe probe = channel.generateProbe();
        CollaboratorProbe control = channel.generateProbe();
        String trigger = render(triggerTemplate, probe.domain());
        String ctrl = render(controlTemplate, control.domain());

        String url = ctx.baseRequest().url();
        if (ctx.scopeGuard() != null
                && (!ctx.scopeGuard().allows(url, trigger) || !ctx.scopeGuard().allows(url, ctrl))) {
            return Result.asBlocked();
        }

        int sent = 0;
        ResponseView triggerView = send(ctx, trigger); // Giữ response để controller ghi attempt (UI)
        sent++;
        ResponseView controlView = send(ctx, ctrl);
        sent++;

        List<OobInteraction> interactions = pollWindow(probe.token());
        OracleContext oc = OracleContext.ofRepeated(baseline, Map.of(), "")
                .withAttribute(OutOfBandOracle.ATTR_PROBE_TOKEN, probe.token())
                .withAttribute(OutOfBandOracle.ATTR_CONTROL_TOKEN, control.token())
                .withOobInteractions(interactions);
        return Result.ran(oc, sent, trigger, ctrl, triggerView, controlView);
    }

    private static String render(String template, String domain) {
        return template == null ? "" : template.replace(PLACEHOLDER, domain);
    }

    private static ResponseView send(ToolContext ctx, String payload) {
        HttpRequest req = ctx.mutator().withPayload(ctx.baseRequest(), ctx.target(), payload);
        return ctx.executor().sendAsView(req); // oracle chốt bằng callback; giữ view để UI hiện request
    }

    /**
     * Poll tới khi thấy callback khớp {@code probeToken} hoặc hết cửa sổ. {@code poll()} trả tích lũy
     * (getAllInteractions) nên lấy batch mới nhất. Cửa sổ ≤ 0 ⇒ poll đúng một lần (không ngủ).
     */
    private List<OobInteraction> pollWindow(String probeToken) {
        long deadline = clock.getAsLong() + Math.max(0L, windowMs);
        List<OobInteraction> latest = new ArrayList<>();
        while (true) {
            latest = channel.poll();
            boolean hit = latest.stream().anyMatch(i -> probeToken.equals(i.token()));
            if (hit || clock.getAsLong() >= deadline) {
                break;
            }
            try {
                sleeper.sleep(Math.max(1L, intervalMs));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return latest;
    }
}
