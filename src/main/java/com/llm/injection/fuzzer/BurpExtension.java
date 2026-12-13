package com.llm.injection.fuzzer;

import java.io.File;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.llm.injection.fuzzer.core.task.TaskControls;
import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.config.EncryptingSecretStore;
import com.llm.injection.fuzzer.config.MontoyaSecretStore;
import com.llm.injection.fuzzer.config.SecretStore;
import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.core.task.TaskManager;
import com.llm.injection.fuzzer.core.task.TaskRunner;
import com.llm.injection.fuzzer.http.BurpHttpExecutor;
import com.llm.injection.fuzzer.http.RequestLog;
import com.llm.injection.fuzzer.memory.KnowledgeBase;
import com.llm.injection.fuzzer.memory.SqliteStore;
import com.llm.injection.fuzzer.session.LoginRequestHolder;
import com.llm.injection.fuzzer.ui.AgentSettings;
import com.llm.injection.fuzzer.ui.MainTab;
import com.llm.injection.fuzzer.ui.entry.ContextMenuProvider;
import com.llm.injection.fuzzer.ui.entry.NewTaskDialog;
import com.llm.injection.fuzzer.ui.entry.TaskLauncher;

/**
 * Entrypoint Montoya: đăng ký suite tab + context menu, ráp hạ tầng agent. Burp tự tìm
 * class implement {@code burp.api.montoya.BurpExtension} trong .jar.
 */
public final class BurpExtension implements burp.api.montoya.BurpExtension {

    /** Build identifier shown in the Burp Output tab, so a stale cached .jar is easy to spot. */
    private static final String BUILD_TAG = "llm-injection-fuzzer 1.0";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("LLM Injection Fuzzer");
        Logging log = api.logging();
        log.logToOutput("========================================");
        log.logToOutput("LLM Injection Fuzzer - " + BUILD_TAG);
        log.logToOutput("If you do NOT see the line '" + BUILD_TAG + "', Burp is running an OLD jar → "
                + "Extensions → Remove, then Add the new build/libs/...-all.jar.");
        log.logToOutput("========================================");

        SecretStore secrets = new EncryptingSecretStore(
                new MontoyaSecretStore(api.persistence().preferences()));
        AgentSettings settings = new AgentSettings();
        settings.loadFrom(secrets); // khôi phục provider/API key + budget/safety đã lưu
        RequestLog requestLog = new RequestLog();
        BurpHttpExecutor executor = new BurpHttpExecutor(api.http(), requestLog);
        TaskEventBus events = new TaskEventBus();
        TaskManager taskManager = new TaskManager();
        TaskRunner runner = new TaskRunner(events,
                (task, err) -> log.logToError("Task " + task.id() + " failed: " + err.getMessage(), err));

        SqliteStore store = SqliteStore.open("jdbc:sqlite:" + dbPath());
        KnowledgeBase knowledgeBase = new KnowledgeBase(store);
        if (settings.retentionDays() > 0) { // cưỡng chế retention (Settings)
            int pruned = knowledgeBase.prune(settings.retentionDays());
            if (pruned > 0) {
                log.logToOutput("Memory retention: pruned " + pruned + " finding(s) older than "
                        + settings.retentionDays() + " days.");
            }
        }

        LoginRequestHolder loginHolder = new LoginRequestHolder();
        TaskControls controls = new TaskControls();
        TaskLauncher launcher = new TaskLauncher(settings, executor, knowledgeBase, events,
                api.scope(), api.collaborator(), taskManager, runner, controls, loginHolder, log);

        // Dùng chính font của Burp (hoà hợp giao diện) trước khi dựng UI.
        try {
            com.llm.injection.fuzzer.ui.theme.Theme.adoptBurpFonts(
                    javax.swing.UIManager.getFont("Label.font"), api.userInterface().currentEditorFont());
        } catch (RuntimeException ignored) {
            // môi trường lạ → giữ font mặc định
        }
        MainTab mainTab = new MainTab(taskManager, events, settings, secrets, requestLog, knowledgeBase);
        mainTab.onBurpUi(api.userInterface()); // Request/Response = editor Burp gốc (Pretty/Raw/Hex/Inspector)
        mainTab.onNewTask(() -> new NewTaskDialog(launcher, api, settings, null).show());
        mainTab.onControls(controls);
        mainTab.onSendToRepeater((host, raw) -> {
            try {
                HttpService svc = HttpService.httpService(host, 443, true);
                api.repeater().sendToRepeater(HttpRequest.httpRequest(svc, raw));
                log.logToOutput("Sent to Repeater: " + host);
            } catch (RuntimeException e) {
                log.logToError("Send to Repeater failed", e);
            }
        });
        mainTab.onSendToIntruder((host, raw) -> {
            try {
                HttpService svc = HttpService.httpService(host, 443, true);
                api.intruder().sendToIntruder(HttpRequest.httpRequest(svc, raw));
                log.logToOutput("Sent to Intruder: " + host);
            } catch (RuntimeException e) {
                log.logToError("Send to Intruder failed", e);
            }
        });
        mainTab.onRerun((taskId, extra) -> launcher.rerun(taskId, extra)); // cơ chế 1: tạo task mới
        mainTab.onRerunInPlace((taskId, extra) -> launcher.rerunInPlace(taskId, extra)); // cơ chế 2: chạy lại chính task
        mainTab.onReportIssue(f -> reportIssue(api, log, f));
        api.userInterface().registerSuiteTab("LLM Injection Fuzzer", mainTab.component());
        api.userInterface().registerContextMenuItemsProvider(
                new ContextMenuProvider(launcher, api, settings, loginHolder, log));

        api.extension().registerUnloadingHandler(() -> {
            runner.close();
            try {
                store.close();
            } catch (RuntimeException ignored) {
                // best-effort đóng DB khi unload.
            }
        });

        log.logToOutput("LLM Injection Fuzzer loaded. Open the 'LLM Injection Fuzzer' tab, set provider/API key → "
                + "right-click a request (Proxy/Repeater/Intruder) → 'Scan with LLM Injection Fuzzer'.");
    }

    private static String dbPath() {
        // -Dllmfuzz.db=<path> cho phép tách DB riêng mỗi phiên (ví dụ khi chạy song song nhiều model).
        String override = System.getProperty("llmfuzz.db");
        if (override != null && !override.isBlank()) {
            return override.trim();
        }
        return System.getProperty("user.home", ".") + File.separator + ".llm-injection-fuzzer.db";
    }

    /** Thêm một {@link AuditIssue} vào Target → Issues (Montoya SiteMap). Chữ ký đã kiểm chứng javap. */
    private static void reportIssue(MontoyaApi api, Logging log, Finding f) {
        try {
            String baseUrl = "https://" + f.target().host() + f.target().path();
            AuditIssueSeverity sev = mapSeverity(f.severity().name());
            String detail = "<p>Confirmed <b>" + f.technique() + "</b>-based SQL injection in parameter <b>"
                    + esc(f.target().paramName()) + "</b> (" + f.target().method() + " "
                    + esc(f.target().path()) + ").</p><p>Payload: <code>" + esc(f.payload().rendered())
                    + "</code></p><p>Oracle evidence: " + esc(f.evidence().reasonCode()) + "</p>";
            AuditIssue issue = AuditIssue.auditIssue(
                    "SQL injection (LLM Injection Fuzzer) - " + f.technique(),
                    detail,
                    "Use parameterised queries / prepared statements; validate and escape user input.",
                    baseUrl,
                    sev,
                    AuditIssueConfidence.FIRM,
                    "SQL injection lets an attacker interfere with the queries an application makes to its database.",
                    "Parameterise all database queries; apply least-privilege DB accounts.",
                    sev);
            api.siteMap().add(issue);
            log.logToOutput("Reported issue to SiteMap: " + baseUrl);
        } catch (RuntimeException e) {
            log.logToError("Report to Burp issues failed", e);
        }
    }

    private static AuditIssueSeverity mapSeverity(String severity) {
        switch (severity) {
            case "CRITICAL":
            case "HIGH":
                return AuditIssueSeverity.HIGH;
            case "MEDIUM":
                return AuditIssueSeverity.MEDIUM;
            case "LOW":
                return AuditIssueSeverity.LOW;
            default:
                return AuditIssueSeverity.INFORMATION;
        }
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
