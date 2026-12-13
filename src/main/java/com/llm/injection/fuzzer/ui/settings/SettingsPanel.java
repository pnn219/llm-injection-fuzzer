package com.llm.injection.fuzzer.ui.settings;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.util.List;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingUtilities;

import com.llm.injection.fuzzer.config.SecretStore;
import com.llm.injection.fuzzer.core.llm.LlmRequest;
import com.llm.injection.fuzzer.core.llm.LlmResponse;
import com.llm.injection.fuzzer.core.llm.provider.GenericRestLlmClient;
import com.llm.injection.fuzzer.core.llm.provider.LlmProviderPreset;
import com.llm.injection.fuzzer.core.llm.provider.LlmProviderPresets;
import com.llm.injection.fuzzer.ui.AgentSettings;
import com.llm.injection.fuzzer.ui.theme.Dialogs;
import com.llm.injection.fuzzer.ui.theme.Forms;
import com.llm.injection.fuzzer.ui.theme.Theme;
import com.llm.injection.fuzzer.ui.theme.Widgets;

/**
 * Tab Settings: provider LLM + Test + Budget + Safety +
 * Memory. Tách khỏi {@code MainTab}; chỉ đọc/ghi {@link AgentSettings} + persist qua
 * {@link SecretStore}.
 */
public final class SettingsPanel {

    private final JComponent root;

    public SettingsPanel(AgentSettings s, SecretStore secrets) {
        this(s, secrets, null);
    }

    /** {@code onGoToTasks}: điều hướng sang tab Tasks (null = không có nút chuyển, chỉ báo đã lưu). */
    public SettingsPanel(AgentSettings s, SecretStore secrets, Runnable onGoToTasks) {
        JComboBox<LlmProviderPreset> provider = new JComboBox<>();
        for (LlmProviderPreset p : LlmProviderPresets.all()) {
            provider.addItem(p);
        }
        provider.setSelectedItem(LlmProviderPresets.byProviderType(s.providerType()));
        Forms.styleComboBox(provider);
        JTextField baseUrl = new JTextField(s.baseUrl());
        JTextField model = new JTextField(s.model());
        JPasswordField apiKey = new JPasswordField(s.apiKey());
        JTextArea extraHeaders = new JTextArea(s.extraHeadersText(), 2, 20);
        JLabel hint = new JLabel("Stored locally; only sent to the chosen API.");
        hint.setForeground(Theme.MUTED2);
        provider.addActionListener(a -> {
            LlmProviderPreset p = (LlmProviderPreset) provider.getSelectedItem();
            if (p != null) {
                baseUrl.setText(p.baseUrl());
                model.setText(p.defaultModel());
                hint.setText(p.hint());
            }
        });
        JButton test = Widgets.button("Test", Widgets.Kind.FLAT);
        test.addActionListener(a -> testConnection(s, provider, baseUrl, model, apiKey, extraHeaders, hint));

        JTextField maxReq = new JTextField(Integer.toString(s.maxRequests()));
        JTextField maxTok = new JTextField(Long.toString(s.budgetTokens()));
        JTextField maxTime = new JTextField(Integer.toString(s.maxTimeMin()));
        JTextField noProg = new JTextField(Integer.toString(s.noProgressSteps()));
        JTextField maxAdapt = new JTextField(Integer.toString(s.maxAdaptSteps()));
        Forms.Switch blockD = new Forms.Switch(
                "Block destructive payloads",
                "Blocks DROP / DELETE / UPDATE / INSERT and destructive stacked ';'. Turn off only if you "
                        + "accept responsibility for running them.",
                s.blockDestructive());
        Forms.Switch scope = new Forms.Switch("Enforce Burp Scope", s.enforceScope());
        JTextField rate = new JTextField(Integer.toString(s.rateLimitPerSec()));
        Forms.Switch recall = new Forms.Switch("Enable memory READ (recall past findings/insights)", s.enableRecall());
        Forms.Switch memWrite = new Forms.Switch("Enable memory WRITE (learn - save findings/lessons)", s.enableMemoryWrite());
        Forms.Switch autoSkip = new Forms.Switch("Auto-skip known targets", s.autoSkipKnown());
        JTextField retention = new JTextField(Integer.toString(s.retentionDays()));
        Forms.field(baseUrl, model, apiKey, maxReq, maxTok, maxTime, noProg, maxAdapt, rate, retention);
        JScrollPane extraHeadersScroll = Forms.fieldAreaScroll(extraHeaders);

        JPanel apiRow = new JPanel(new BorderLayout(6, 0));
        apiRow.setOpaque(false);
        apiRow.add(apiKey, BorderLayout.CENTER);
        apiRow.add(test, BorderLayout.EAST);

        JPanel form = new JPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setOpaque(false);
        // Bề rộng form do layout 80% (pct) điều khiển — không cap cứng.
        JLabel title = new JLabel("Extension settings");
        title.setForeground(Theme.TEXT);
        title.setFont(new java.awt.Font("SansSerif", java.awt.Font.BOLD, 16));
        title.setAlignmentX(Component.LEFT_ALIGNMENT);
        form.add(title);
        form.add(javax.swing.Box.createVerticalStrut(16));
        form.add(Forms.sectionCard("LLM", Forms.grid(2,
                "Provider", provider, "Model", model, "Base URL", baseUrl, "API key", apiRow,
                "Extra headers", extraHeadersScroll), hint));
        form.add(javax.swing.Box.createVerticalStrut(16));
        form.add(Forms.sectionCard("Default budget", Forms.grid(2,
                "Max requests", maxReq, "Max tokens", maxTok,
                "Max time (min)", maxTime, "Stop if no progress (steps)", noProg,
                "Max adapt steps / technique", maxAdapt),
                Forms.note("Hard ceilings - a scan stops as soon as any one limit is reached. "
                        + "Adapt steps = how many shape-payload rounds a technique gets (UNION needs ~10).")));
        form.add(javax.swing.Box.createVerticalStrut(16));
        form.add(Forms.sectionCard("Safety", Forms.vbox(blockD, scope,
                Forms.labelled("Rate limit (req/s)", rate)), null));
        form.add(javax.swing.Box.createVerticalStrut(16));
        form.add(Forms.sectionCard("Memory", Forms.vbox(recall, memWrite, autoSkip,
                Forms.labelled("Retention (days)", retention)), null));

        // Căn giữa cột 720 trong vùng cuộn (bám design max-width:720; margin:0 auto).
        // Cột rộng ~80% (lề 10% mỗi bên), responsive theo bề rộng cửa sổ.
        JPanel pct = new JPanel();
        pct.setBackground(Theme.BG);
        pct.add(form);
        pct.setLayout(new java.awt.LayoutManager() {
            @Override
            public void addLayoutComponent(String name, Component comp) {
            }

            @Override
            public void removeLayoutComponent(Component comp) {
            }

            @Override
            public Dimension preferredLayoutSize(java.awt.Container parent) {
                int w = parent.getWidth() > 0 ? parent.getWidth() : 1000;
                int fw = Math.min(760, Math.max(320, (int) (w * 0.85)));
                form.setSize(fw, Short.MAX_VALUE);
                return new Dimension(w, form.getPreferredSize().height + 36);
            }

            @Override
            public Dimension minimumLayoutSize(java.awt.Container parent) {
                return preferredLayoutSize(parent);
            }

            @Override
            public void layoutContainer(java.awt.Container parent) {
                int w = parent.getWidth();
                int fw = Math.min(760, Math.max(320, (int) (w * 0.85)));
                int margin = Math.max(16, (w - fw) / 2);
                form.setSize(fw, Short.MAX_VALUE);
                form.setBounds(margin, 20, fw, form.getPreferredSize().height);
            }
        });

        JScrollPane scroll = new JScrollPane(pct);
        scroll.setBorder(null);
        scroll.getViewport().setBackground(Theme.BG);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        // Footer cố định (không cuộn): Cancel · Save, căn phải, viền trên (bám design).
        JButton save = Widgets.button("Save", Widgets.Kind.ACCENT);
        save.addActionListener(a -> {
            LlmProviderPreset p = (LlmProviderPreset) provider.getSelectedItem();
            s.providerType(p == null ? "openai" : p.providerType());
            s.baseUrl(baseUrl.getText().trim());
            s.model(model.getText().trim());
            s.apiKey(new String(apiKey.getPassword()));
            s.extraHeadersText(extraHeaders.getText());
            s.maxRequests(Forms.parseInt(maxReq.getText(), s.maxRequests()));
            s.budgetTokens(Forms.parseLong(maxTok.getText(), s.budgetTokens()));
            s.maxTimeMin(Forms.parseInt(maxTime.getText(), s.maxTimeMin()));
            s.noProgressSteps(Forms.parseInt(noProg.getText(), s.noProgressSteps()));
            s.maxAdaptSteps(Forms.parseInt(maxAdapt.getText(), s.maxAdaptSteps()));
            s.blockDestructive(blockD.selected());
            s.enforceScope(scope.selected());
            s.rateLimitPerSec(Forms.parseInt(rate.getText(), s.rateLimitPerSec()));
            s.enableRecall(recall.selected());
            s.enableMemoryWrite(memWrite.selected());
            s.autoSkipKnown(autoSkip.selected());
            s.retentionDays(Forms.parseInt(retention.getText(), s.retentionDays()));
            s.saveTo(secrets);
            hint.setText(secrets != null ? "Saved (persist across restart)." : "Saved (session only).");
            // Settings trước đây lưu "im lặng" → phản hồi rõ + cho người dùng sang Tasks chạy ngay hoặc ở lại.
            if (onGoToTasks != null) {
                boolean go = Dialogs.confirm(save, "Settings saved",
                        (secrets != null ? "Settings saved (persist across restart)."
                                : "Settings saved (this session only).")
                                + " Go to Tasks to start a scan, or stay here to keep editing?",
                        "Go to Tasks", "Stay in Settings", Dialogs.Kind.SUCCESS);
                if (go) {
                    onGoToTasks.run();
                }
            }
        });
        // "Discard changes" (không phải "Cancel"): Settings là tab, nút này REVERT các ô chưa lưu về giá trị
        // đã lưu — không đóng gì. Tên cũ "Cancel" dễ hiểu nhầm là đóng/huỷ.
        JButton cancel = Widgets.button("Discard changes", Widgets.Kind.FLAT);
        cancel.setToolTipText("Revert unsaved edits to the last saved settings");
        cancel.addActionListener(a -> {
            provider.setSelectedItem(LlmProviderPresets.byProviderType(s.providerType()));
            baseUrl.setText(s.baseUrl());
            model.setText(s.model());
            apiKey.setText(s.apiKey());
            extraHeaders.setText(s.extraHeadersText());
            maxReq.setText(Integer.toString(s.maxRequests()));
            maxTok.setText(Long.toString(s.budgetTokens()));
            maxTime.setText(Integer.toString(s.maxTimeMin()));
            noProg.setText(Integer.toString(s.noProgressSteps()));
            maxAdapt.setText(Integer.toString(s.maxAdaptSteps()));
            rate.setText(Integer.toString(s.rateLimitPerSec()));
            retention.setText(Integer.toString(s.retentionDays()));
            blockD.set(s.blockDestructive());
            scope.set(s.enforceScope());
            recall.set(s.enableRecall());
            memWrite.set(s.enableMemoryWrite());
            autoSkip.set(s.autoSkipKnown());
            hint.setText("Reverted to saved settings.");
        });
        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        footer.setBackground(Theme.PANEL);
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Theme.pad(10, 16, 10, 16)));
        footer.add(cancel);
        footer.add(save);

        JPanel wrap = new JPanel(new BorderLayout());
        wrap.setBackground(Theme.BG);
        wrap.add(scroll, BorderLayout.CENTER);
        wrap.add(footer, BorderLayout.SOUTH);
        root = wrap;
        scroll.getVerticalScrollBar().setUI(new javax.swing.plaf.basic.BasicScrollBarUI() {
            @Override
            protected void configureScrollBarColors() {
                this.thumbColor = Theme.BORDER2;
                this.trackColor = Theme.PANEL;
            }
            @Override
            protected JButton createDecreaseButton(int orientation) {
                return zeroBtn();
            }
            @Override
            protected JButton createIncreaseButton(int orientation) {
                return zeroBtn();
            }
            private JButton zeroBtn() {
                JButton b = new JButton();
                b.setPreferredSize(new Dimension(0, 0));
                return b;
            }
        });
    }

    public JComponent component() {
        return root;
    }

    private void testConnection(AgentSettings settings, JComboBox<LlmProviderPreset> provider,
            JTextField baseUrl, JTextField model, JPasswordField apiKey, JTextArea extraHeaders, JLabel hint) {
        LlmProviderPreset p = (LlmProviderPreset) provider.getSelectedItem();
        settings.providerType(p == null ? "openai" : p.providerType());
        settings.baseUrl(baseUrl.getText().trim());
        settings.model(model.getText().trim());
        settings.apiKey(new String(apiKey.getPassword()));
        settings.extraHeadersText(extraHeaders.getText());
        if (!settings.ready()) {
            hint.setText("Set base URL and model first.");
            return;
        }
        hint.setText("Testing " + settings.codec().endpoint(settings.toProviderConfig()) + " ...");
        new Thread(() -> {
            String msg;
            try {
                LlmResponse r = new GenericRestLlmClient(settings.codec(), settings.toProviderConfig())
                        .complete(new LlmRequest("Health check. Reply JSON {\"ok\":true}.", "ping", List.of()));
                msg = r.content().isEmpty() ? "No content (check model/endpoint)."
                        : "OK - replied (" + r.tokensUsed() + " tok).";
            } catch (RuntimeException ex) {
                Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                msg = "Failed: " + cause.getMessage();
            }
            String out = msg;
            SwingUtilities.invokeLater(() -> hint.setText(out));
        }, "llm-test").start();
    }
}
