package com.llm.injection.fuzzer.ui.entry;

import java.awt.Component;
import java.util.List;

import javax.swing.JMenuItem;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import com.llm.injection.fuzzer.session.LoginRequestHolder;
import com.llm.injection.fuzzer.ui.AgentSettings;
import com.llm.injection.fuzzer.ui.theme.Dialogs;

/**
 * Context menu trên Proxy/Repeater/Intruder (doc 2/5.2): "Scan with LLM Injection Fuzzer" mở
 * {@link NewTaskDialog} prefilled request đang chọn; "Set as login request" lưu request đăng nhập.
 */
public final class ContextMenuProvider implements ContextMenuItemsProvider {

    private final TaskLauncher launcher;
    private final MontoyaApi api;
    private final AgentSettings settings;
    private final LoginRequestHolder loginHolder;
    private final Logging log;

    public ContextMenuProvider(TaskLauncher launcher, MontoyaApi api, AgentSettings settings,
            LoginRequestHolder loginHolder, Logging log) {
        this.launcher = launcher;
        this.api = api;
        this.settings = settings;
        this.loginHolder = loginHolder;
        this.log = log;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        HttpRequest base = selectedRequest(event);
        if (base == null) {
            return List.of();
        }
        String source = sourceLabel(event.invocationType());
        java.util.Set<String> insertion = insertionParams(event, base);
        JMenuItem scan = new JMenuItem("Scan with LLM Injection Fuzzer");
        scan.addActionListener(a ->
                new NewTaskDialog(launcher, api, settings, base, source, insertion).show());
        JMenuItem setLogin = new JMenuItem("Set as login request (LLM Injection Fuzzer)");
        setLogin.addActionListener(a -> {
            if (loginHolder != null) {
                loginHolder.set(base);
                log.logToOutput("Login request set: " + base.method() + " " + base.url()
                        + " - the scan will auto re-login when the session is lost.");
                Dialogs.message(null, "Login request set",
                        base.method() + " " + base.url()
                                + "\n\nNew scans will auto re-login when the session drops.\n"
                                + "You can also change it in the New Task dialog → Session / auth.",
                        Dialogs.Kind.SUCCESS);
            }
        });
        return List.of(scan, setLogin);
    }

    private static HttpRequest selectedRequest(ContextMenuEvent event) {
        if (!event.selectedRequestResponses().isEmpty()) {
            return event.selectedRequestResponses().get(0).request();
        }
        return event.messageEditorRequestResponse().map(m -> m.requestResponse().request()).orElse(null);
    }

    /** Nhãn nguồn theo nơi gọi context-menu (Proxy/Repeater/Intruder) — hiện ở New-task dialog. */
    private static String sourceLabel(InvocationType t) {
        if (t == InvocationType.PROXY_HISTORY) {
            return "Proxy history";
        }
        if (t == InvocationType.PROXY_INTERCEPT) {
            return "Proxy intercept";
        }
        if (t == InvocationType.INTRUDER_PAYLOAD_POSITIONS || t == InvocationType.INTRUDER_ATTACK_RESULTS) {
            return "Intruder";
        }
        if (t == InvocationType.MESSAGE_EDITOR_REQUEST || t == InvocationType.MESSAGE_VIEWER_REQUEST) {
            return "Repeater";
        }
        return "Request";
    }

    /** Tên param nằm trong insertion-point (§marker§) khi gọi từ Intruder; null nếu không phải Intruder. */
    private static java.util.Set<String> insertionParams(ContextMenuEvent event, HttpRequest base) {
        if (!event.isFrom(InvocationType.INTRUDER_PAYLOAD_POSITIONS)) {
            return null;
        }
        java.util.List<Marker> markers = base.markers();
        if (markers == null || markers.isEmpty()) {
            return null;
        }
        java.util.Set<String> names = new java.util.LinkedHashSet<>();
        for (ParsedHttpParameter p : base.parameters()) {
            Range v = p.valueOffsets();
            if (v == null) {
                continue;
            }
            for (Marker m : markers) {
                Range r = m.range();
                if (r != null && v.startIndexInclusive() < r.endIndexExclusive()
                        && r.startIndexInclusive() < v.endIndexExclusive()) {
                    names.add(p.name());
                    break;
                }
            }
        }
        return names.isEmpty() ? null : names;
    }
}
