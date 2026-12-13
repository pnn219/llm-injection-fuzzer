package com.llm.injection.fuzzer.ui.entry;

import java.util.List;

import burp.api.montoya.collaborator.Collaborator;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scope.Scope;
import com.llm.injection.fuzzer.config.ExtensionConfig;
import com.llm.injection.fuzzer.core.controller.ScopeSafetyGuard;
import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.core.llm.LlmClient;
import com.llm.injection.fuzzer.core.llm.provider.GenericRestLlmClient;
import com.llm.injection.fuzzer.core.task.AgentFactory;
import com.llm.injection.fuzzer.core.task.OobConfirmation;
import com.llm.injection.fuzzer.core.task.TaskControl;
import com.llm.injection.fuzzer.core.task.TaskController;
import com.llm.injection.fuzzer.core.task.TaskControls;
import com.llm.injection.fuzzer.core.task.TaskManager;
import com.llm.injection.fuzzer.core.task.TaskRunner;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.http.CollaboratorClient;
import com.llm.injection.fuzzer.memory.KnowledgeBase;
import com.llm.injection.fuzzer.model.ParamLocation;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.model.ParamType;
import com.llm.injection.fuzzer.model.RunProfile;
import com.llm.injection.fuzzer.model.Task;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.session.LoginRequestHolder;
import com.llm.injection.fuzzer.ui.AgentSettings;

/**
 * Gom logic tạo + chạy task cho mọi entry point (context menu, New-task dialog). Dựng
 * {@link TaskController} từ {@link AgentSettings} (budget/safety/recall) và chạy nền qua
 * {@link TaskRunner}. Tách khỏi UI để dialog/menu dùng chung.
 */
public final class TaskLauncher {

    private final AgentSettings settings;
    private final BurpHttpExecutor executor;
    private final KnowledgeBase knowledgeBase;
    private final TaskEventBus events;
    private final Scope scope;
    private final Collaborator collaborator; // nullable
    private final TaskManager taskManager;
    private final TaskRunner runner;
    private final TaskControls controls;
    private final LoginRequestHolder loginHolder;
    private final Logging log;
    // Lưu đủ thông tin để chạy lại từng task (Re-run / Increase budget & continue).
    private final java.util.Map<String, RerunSpec> rerunSpecs = new java.util.concurrent.ConcurrentHashMap<>();

    private static final class RerunSpec {
        final HttpRequest request;
        final ParsedHttpParameter param;
        final String prompt;
        final boolean interactive;
        final String source;
        final java.util.Set<Technique> techniqueScope; // rỗng = All (giữ scope user chọn khi re-run)

        RerunSpec(HttpRequest request, ParsedHttpParameter param, String prompt, boolean interactive,
                String source, java.util.Set<Technique> techniqueScope) {
            this.request = request;
            this.param = param;
            this.prompt = prompt;
            this.interactive = interactive;
            this.source = source;
            this.techniqueScope = techniqueScope;
        }
    }

    public TaskLauncher(AgentSettings settings, BurpHttpExecutor executor, KnowledgeBase knowledgeBase,
            TaskEventBus events, Scope scope, Collaborator collaborator, TaskManager taskManager,
            TaskRunner runner, TaskControls controls, LoginRequestHolder loginHolder, Logging log) {
        this.settings = settings;
        this.executor = executor;
        this.knowledgeBase = knowledgeBase;
        this.events = events;
        this.scope = scope;
        this.collaborator = collaborator;
        this.taskManager = taskManager;
        this.runner = runner;
        this.controls = controls;
        this.loginHolder = loginHolder;
        this.log = log;
    }

    public boolean ready() {
        return settings.ready();
    }

    /**
     * Khởi chạy một scan cho {@code request} với các tham số {@code chosen} + prompt + budget override.
     * Trả số task tạo được (0 nếu lỗi/không hợp lệ). {@code config} có thể null → dùng settings.
     */
    /** Cho New-task dialog đọc/hiển thị login request đang cấu hình (session handling). */
    public LoginRequestHolder loginHolder() {
        return loginHolder;
    }

    /** Overload cũ: dùng login request toàn cục (context menu "Set as login request"). */
    public int launch(HttpRequest request, List<ParsedHttpParameter> chosen, String prompt,
            ExtensionConfig config, boolean interactive, String source) {
        return launch(request, chosen, prompt, config, interactive, source,
                loginHolder == null ? null : loginHolder.get());
    }

    /** Overload có {@code loginRequest} tường minh — technique-scope = All (không ràng buộc). */
    public int launch(HttpRequest request, List<ParsedHttpParameter> chosen, String prompt,
            ExtensionConfig config, boolean interactive, String source, HttpRequest loginRequest) {
        return launch(request, chosen, prompt, config, interactive, source, loginRequest, null);
    }

    /**
     * Overload đầy đủ (New-task dialog): {@code techniqueScope} = giới hạn kỹ thuật user chọn (như sqlmap
     * {@code --technique}); null/rỗng = All (mặc định, prompt điều khiển như cũ).
     */
    public int launch(HttpRequest request, List<ParsedHttpParameter> chosen, String prompt,
            ExtensionConfig config, boolean interactive, String source, HttpRequest loginRequest,
            java.util.Set<Technique> techniqueScope) {
        if (!settings.ready()) {
            warn("LLM not configured: Settings tab → LLM provider → Save.");
            return 0;
        }
        if (request == null || chosen == null || chosen.isEmpty()) {
            warn("No request or parameter selected to fuzz.");
            return 0;
        }
        ScopeSafetyGuard scopeGuard = new ScopeSafetyGuard(scope, settings.blockDestructive(),
                settings.enforceScope());
        if (settings.enforceScope() && !scopeGuard.inScope(request.url())) {
            warn("Outside Burp Scope: " + request.url());
            return 0;
        }
        executor.rateLimitPerSec(settings.rateLimitPerSec()); // cưỡng chế rate limit (Settings)
        ExtensionConfig cfg = config != null ? config : settings.toExtensionConfig();
        RunProfile profile = RunProfile.of(settings.enableRecall(), settings.enableMemoryWrite(), true, true);
        String p = (prompt == null || prompt.isBlank()) ? "Find SQL injection" : prompt.trim();
        int started = 0;
        try {
            LlmClient llm = newLlmClient();
            for (ParsedHttpParameter param : chosen) {
                ParamTarget target = toTarget(request, param);
                Task task = taskManager.create(p + "  (" + target.paramName() + ")", target);
                task.setSource(source == null ? "" : source);
                submitScan(task, request, param, p, cfg, profile, llm, interactive, source, loginRequest,
                        techniqueScope);
                started++;
            }
        } catch (RuntimeException e) {
            warn("Could not start scan: " + e.getMessage());
        }
        return started;
    }

    /**
     * Dựng controller cho một {@link Task} (đã tạo hoặc tái dùng) + gắn control + lưu spec chạy lại + submit
     * chạy nền. Dùng chung cho {@link #launch} (task mới) và {@link #rerunInPlace} (chạy lại chính task đó).
     */
    private void submitScan(Task task, HttpRequest request, ParsedHttpParameter param, String prompt,
            ExtensionConfig cfg, RunProfile profile, LlmClient llm, boolean interactive, String source,
            HttpRequest loginRequest, java.util.Set<Technique> techniqueScope) {
        ParamTarget target = toTarget(request, param);
        ScopeSafetyGuard scopeGuard = new ScopeSafetyGuard(scope, settings.blockDestructive(),
                settings.enforceScope());
        OobConfirmation.OobChannel oobChannel = oobChannel();
        TaskController controller = AgentFactory.build(task.id(), cfg, executor, llm,
                knowledgeBase, events, scopeGuard, request, target, profile, oobChannel, loginRequest);
        controller.techniqueScope(techniqueScope); // giới hạn kỹ thuật user chọn (rỗng/null = All)
        // Control mới cho mỗi lần chạy (lần trước có thể đã stopped) → tránh dùng lại cờ stop cũ.
        TaskControl control = controls != null ? controls.create(task.id()) : null;
        if (control != null) {
            controller.control(control);
            control.setInteractive(interactive); // Interactive approval (nếu bật)
        }
        rerunSpecs.put(task.id(), new RerunSpec(request, param, prompt, interactive, source,
                techniqueScope == null ? java.util.Set.of() : techniqueScope));
        runner.submit(task, controller::run);
        if (log != null) {
            log.logToOutput("Scan started " + task.id() + " param=" + target.paramName()
                    + (oobChannel != null ? " (OOB on)" : "")
                    + (interactive ? " [interactive - approve/edit/skip each payload]" : ""));
        }
    }

    private LlmClient newLlmClient() {
        // Ghi raw an toàn: logToError của Burp có thể NPE (logging null lúc unload/đa luồng) — rawSink chạy
        // trong lời gọi LLM (nhánh parse rỗng) nên nếu ném sẽ bị coi nhầm là lỗi LLM. Nuốt lỗi logging.
        java.util.function.Consumer<String> rawSink = log == null ? null
                : msg -> {
                    try {
                        log.logToError("[LLM raw] " + msg);
                    } catch (RuntimeException ignored) {
                        // logging hỏng → bỏ qua, không được phá luồng chạy thật
                    }
                };
        return new LoggingLlmClient(
                new GenericRestLlmClient(settings.codec(), settings.toProviderConfig(), rawSink), log);
    }

    /**
     * Cơ chế 1 — <b>Re-run thành TASK mới</b>: tạo task khác từ request/param/prompt gốc, giữ task cũ trong
     * danh sách làm lịch sử. {@code extraRequests}>0 → tăng trần Max requests. Trả số task tạo (0 nếu lỗi).
     */
    public int rerun(String taskId, int extraRequests) {
        RerunSpec spec = rerunSpecs.get(taskId);
        if (spec == null) {
            warn("No re-run info found for task " + taskId + " (possibly from a previous session).");
            return 0;
        }
        ExtensionConfig cfg = extraRequests > 0 ? settings.toExtensionConfig(extraRequests) : null;
        return launch(spec.request, List.of(spec.param), spec.prompt, cfg, spec.interactive, spec.source,
                loginHolder == null ? null : loginHolder.get(), spec.techniqueScope);
    }

    /**
     * Cơ chế 2 — <b>Re-run tại chỗ</b> (chạy lại chính task đang dang dở): không tạo task mới. Reset kết quả
     * của task cũ rồi chạy lại controller trên cùng id (giữ vị trí trong danh sách). Dùng cho task đã
     * stopped/failed/budget-ceiling mà người dùng muốn chạy lại chính nó. Trả {@code true} nếu đã khởi chạy.
     */
    public boolean rerunInPlace(String taskId, int extraRequests) {
        if (!settings.ready()) {
            warn("LLM not configured: Settings tab → LLM provider → Save.");
            return false;
        }
        RerunSpec spec = rerunSpecs.get(taskId);
        Task task = taskManager.get(taskId).orElse(null);
        if (spec == null || task == null) {
            warn("No re-run info found for task " + taskId + " (possibly from a previous session).");
            return false;
        }
        if (runner.isRunning(taskId)) {
            warn("Task " + taskId + " is running - cannot re-run in place.");
            return false;
        }
        executor.rateLimitPerSec(settings.rateLimitPerSec());
        ExtensionConfig cfg = extraRequests > 0 ? settings.toExtensionConfig(extraRequests)
                : settings.toExtensionConfig();
        RunProfile profile = RunProfile.of(settings.enableRecall(), settings.enableMemoryWrite(), true, true);
        // Reset kết quả task cũ → chạy lại từ đầu trên cùng id (UI sẽ xoá runtime tương ứng).
        task.setResult("", java.util.List.of());
        task.setState(com.llm.injection.fuzzer.model.TaskState.QUEUED);
        try {
            submitScan(task, spec.request, spec.param, spec.prompt, cfg, profile, newLlmClient(),
                    spec.interactive, spec.source,
                    loginHolder == null ? null : loginHolder.get(), spec.techniqueScope);
            return true;
        } catch (RuntimeException e) {
            warn("Could not re-run task " + taskId + ": " + e.getMessage());
            return false;
        }
    }

    private void warn(String msg) {
        // Montoya Logging có thể NPE khi gọi logToError (ref cũ/null sau khi extension reload, hoặc đa luồng) —
        // dù log != null. Nuốt lỗi để launch không chết vì telemetry (bug: bridge launch NPE sau reload).
        if (log != null) {
            try {
                log.logToError(msg);
            } catch (RuntimeException ignored) {
                // logging hỏng → bỏ qua, không được phá luồng chạy thật
            }
        }
    }

    private OobConfirmation.OobChannel oobChannel() {
        if (collaborator == null) {
            return null;
        }
        try {
            return CollaboratorClient.create(collaborator);
        } catch (RuntimeException e) {
            return null;
        }
    }

    static ParamTarget toTarget(HttpRequest request, ParsedHttpParameter p) {
        return ParamTarget.of(request.httpService().host(), request.pathWithoutQuery(), request.method(),
                p.name(), mapLocation(p.type()), inferType(p.value()), p.value());
    }

    static ParamLocation mapLocation(HttpParameterType type) {
        switch (type) {
            case URL:
                return ParamLocation.QUERY;
            case COOKIE:
                return ParamLocation.COOKIE;
            case JSON:
                return ParamLocation.JSON;
            case MULTIPART_ATTRIBUTE:
                return ParamLocation.MULTIPART;
            default:
                return ParamLocation.BODY;
        }
    }

    static ParamType inferType(String value) {
        return value != null && value.matches("-?\\d+") ? ParamType.NUMERIC : ParamType.STRING;
    }
}
