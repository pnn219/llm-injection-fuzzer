package com.llm.injection.fuzzer.ui.entry;

import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.Scrollable;
import javax.swing.ScrollPaneConstants;
import javax.swing.plaf.basic.BasicScrollBarUI;
import javax.swing.text.JTextComponent;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.llm.injection.fuzzer.config.ExtensionConfig;
import com.llm.injection.fuzzer.core.controller.BudgetGuard;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.session.LoginRequestHolder;
import com.llm.injection.fuzzer.ui.AgentSettings;
import com.llm.injection.fuzzer.ui.WrapLayout;
import com.llm.injection.fuzzer.ui.theme.Forms;
import com.llm.injection.fuzzer.ui.theme.NavIcon;
import com.llm.injection.fuzzer.ui.theme.Theme;
import com.llm.injection.fuzzer.ui.theme.Widgets;

/**
 * Dialog "New LLM Injection Fuzzer task" (prototype màn NewTask/NewTaskProxy):
 * Chọn nguồn request (prefilled từ context-menu / Proxy history / paste raw), prompt,
 * tham số mục tiêu, run mode, techniques, budget → tạo + chạy task qua {@link TaskLauncher}.
 * Đồng bộ màu sắc chuẩn Theme (hỗ trợ hoàn hảo cả Dark và Light, không đụng L&F của Burp).
 */
public final class NewTaskDialog {

    private final TaskLauncher launcher;
    private final MontoyaApi api;
    private final AgentSettings settings;
    private final HttpRequest prefill; // nullable

    private HttpRequest current;
    private final JPanel paramsBox = new JPanel();
    private final List<ParamRow> paramRows = new ArrayList<>();
    private final List<TechChip> techChips = new ArrayList<>(); // giới hạn kỹ thuật (mặc định bật hết = All)
    private final JLabel sourcePathLabel = new JLabel();
    private final JLabel sourceHostLabel = new JLabel();
    private final JLabel paramSub = new JLabel();
    private final String sourceName; // nhãn nguồn: Proxy history/Proxy intercept/Repeater/Intruder
    private final java.util.Set<String> insertionParams; // tên param thuộc insertion-point Intruder (nullable)
    private final LoginRequestHolder loginHolder; // session handling (nullable) — lấy từ launcher

    private boolean isAutonomous = true;
    private HttpRequest selectedLogin; // login request chọn trong dialog (re-login khi mất phiên)

    public NewTaskDialog(TaskLauncher launcher, MontoyaApi api, AgentSettings settings, HttpRequest prefill) {
        this(launcher, api, settings, prefill, prefill != null ? "Proxy history" : "Request", null);
    }

    public NewTaskDialog(TaskLauncher launcher, MontoyaApi api, AgentSettings settings, HttpRequest prefill,
            String sourceName, java.util.Set<String> insertionParams) {
        this.launcher = launcher;
        this.api = api;
        this.settings = settings;
        this.prefill = prefill;
        this.current = prefill;
        this.sourceName = sourceName == null ? "Request" : sourceName;
        this.insertionParams = insertionParams;
        this.loginHolder = launcher != null ? launcher.loginHolder() : null;
        this.selectedLogin = loginHolder != null ? loginHolder.get() : null;
    }

    public void show() {
        // Owner = Burp main frame → dialog kế thừa icon Burp Suite (thay icon Java mặc định) + parent/modal đúng.
        Frame owner = suiteFrame();
        JDialog dialog = new JDialog(owner, "New LLM Injection Fuzzer task", true);
        dialog.setContentPane(buildContent(dialog));
        dialog.setSize(880, 820);
        dialog.setMinimumSize(new Dimension(820, 640));
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
    }

    /** Frame chính của Burp (để dialog kế thừa icon Burp). null khi headless/không có UI → fallback an toàn. */
    private Frame suiteFrame() {
        try {
            if (api != null && api.userInterface() != null) {
                return api.userInterface().swingUtils().suiteFrame();
            }
        } catch (RuntimeException ignored) {
            // môi trường không có UI (test headless) → null
        }
        return null;
    }

    public JPanel buildContent(JDialog dialog) {
        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(Theme.PANEL2);

        // === Form Scroll Body (Không dùng inner header bar để tránh đè 2 title bar với OS) ===
        JPanel form = new FormPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setBackground(Theme.PANEL2);
        form.setBorder(Theme.pad(16, 20, 16, 20));

        // --- 1. Source Section ---
        JComboBox<String> sourceMode = new JComboBox<>();
        if (prefill != null) {
            sourceMode.addItem("Selected request");
        }
        sourceMode.addItem("From Proxy history");
        sourceMode.addItem("Paste raw request");
        styleComboBox(sourceMode);

        JComboBox<HistoryItem> history = new JComboBox<>();
        for (HistoryItem it : recentHistory()) {
            history.addItem(it);
        }
        styleComboBox(history);

        JTextArea raw = new JTextArea(4, 40);
        raw.setLineWrap(false);
        field(raw);

        JPanel sourceCardHolder = new JPanel(new BorderLayout());
        sourceCardHolder.setOpaque(false);
        sourceCardHolder.setAlignmentX(Component.LEFT_ALIGNMENT);

        // Prefilled source card
        Widgets.Card sourceCard = new Widgets.Card(8, Theme.PANEL, Theme.BORDER2);
        sourceCard.setLayout(new BorderLayout(10, 0));
        sourceCard.setBorder(Theme.pad(9, 12, 9, 12));

        JPanel sourceInfo = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        sourceInfo.setOpaque(false);
        JLabel sourcePrefix = new JLabel(sourceName + " - ");
        sourcePrefix.setFont(Theme.MONO);
        sourcePrefix.setForeground(Theme.MUTED);
        sourcePathLabel.setFont(Theme.MONO);
        sourcePathLabel.setForeground(Theme.TEXT);
        sourceHostLabel.setFont(Theme.MONO);
        sourceHostLabel.setForeground(Theme.MUTED);
        sourceInfo.add(sourcePrefix);
        sourceInfo.add(sourcePathLabel);
        sourceInfo.add(sourceHostLabel);

        JButton changeBtn = new JButton("Change");
        changeBtn.setContentAreaFilled(false);
        changeBtn.setOpaque(false); // tránh hộp nền vuông tối ở FlatLaf (Burp)
        changeBtn.setBorderPainted(false);
        changeBtn.setFocusPainted(false);
        changeBtn.setForeground(Theme.BLUE);
        Widgets.lockTextColor(changeBtn); // giữ chữ sáng khi nhấn/giữ
        changeBtn.setFont(Theme.SANS.deriveFont(12f));
        changeBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        sourceCard.add(sourceInfo, BorderLayout.CENTER);
        sourceCard.add(changeBtn, BorderLayout.EAST);

        JPanel sourceSelector = new JPanel(new BorderLayout(6, 6));
        sourceSelector.setOpaque(false);
        sourceSelector.add(sourceMode, BorderLayout.NORTH);
        JPanel sourceSubCard = new JPanel(new BorderLayout());
        sourceSubCard.setOpaque(false);
        sourceSelector.add(sourceSubCard, BorderLayout.CENTER);

        boolean[] showSelector = {prefill == null};
        Runnable renderSource = () -> {
            sourceCardHolder.removeAll();
            if (showSelector[0]) {
                sourceCardHolder.add(sourceSelector, BorderLayout.CENTER);
                String sel = (String) sourceMode.getSelectedItem();
                sourceSubCard.removeAll();
                if ("From Proxy history".equals(sel)) {
                    sourceSubCard.add(history, BorderLayout.CENTER);
                    HistoryItem it = (HistoryItem) history.getSelectedItem();
                    setCurrent(it == null ? null : it.request);
                } else if ("Paste raw request".equals(sel)) {
                    JPanel p = new JPanel(new BorderLayout(0, 4));
                    p.setOpaque(false);
                    p.add(new JScrollPane(raw), BorderLayout.CENTER);
                    JButton parseBtn = Widgets.button("Parse request", Widgets.Kind.FLAT);
                    parseBtn.addActionListener(e -> setCurrent(parseRaw(raw.getText())));
                    p.add(parseBtn, BorderLayout.SOUTH);
                    sourceSubCard.add(p, BorderLayout.CENTER);
                    setCurrent(parseRaw(raw.getText()));
                } else {
                    setCurrent(prefill);
                }
            } else {
                sourceCardHolder.add(sourceCard, BorderLayout.CENTER);
                setCurrent(prefill);
            }
            sourceCardHolder.revalidate();
            sourceCardHolder.repaint();
        };

        changeBtn.addActionListener(e -> {
            showSelector[0] = true;
            renderSource.run();
        });
        sourceMode.addActionListener(e -> renderSource.run());
        history.addActionListener(e -> {
            HistoryItem it = (HistoryItem) history.getSelectedItem();
            setCurrent(it == null ? null : it.request);
        });

        form.add(sectionTitle("SOURCE"));
        form.add(Box.createVerticalStrut(7));
        form.add(sourceCardHolder);
        form.add(Box.createVerticalStrut(15));

        // --- 2. Prompt Section ---
        form.add(sectionTitle("PROMPT"));
        form.add(Box.createVerticalStrut(7));

        JTextArea prompt = new JTextArea(
                "Find SQL injection in all parameters. Consider EVERY technique the evidence supports "
                        + "- error, boolean (incl. conditional errors), time, UNION, inline, stacked, "
                        + "out-of-band (Collaborator), and auth bypass on login forms - not just one. Don't "
                        + "stop while budget remains and a probe signal is still untested. The deterministic "
                        + "oracle confirms every finding.", 3, 40);
        prompt.setLineWrap(true);
        prompt.setWrapStyleWord(true);
        field(prompt);
        prompt.setFont(new Font("SansSerif", Font.PLAIN, 13));

        JScrollPane promptScroll = new JScrollPane(prompt);
        // Bo tròn vừa khung prompt qua FlatLaf (arc=8, khớp field/card) — thay LineBorder vuông.
        promptScroll.putClientProperty("FlatLaf.style", "arc: 8; borderColor: " + Widgets.hex(Theme.BORDER2));
        promptScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        JPanel suggestions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        suggestions.setOpaque(false);
        JLabel sugLabel = new JLabel("Suggestions:");
        sugLabel.setForeground(Theme.MUTED2);
        sugLabel.setFont(Theme.SANS.deriveFont(11f));
        suggestions.add(sugLabel);

        for (String sug : new String[] {"Focus on auth fields", "Blind SQLi only", "Try WAF bypass",
                "Extract DB version"}) {
            JButton chip = pillButton("+ " + sug);
            chip.addActionListener(a -> {
                String cur = prompt.getText().trim();
                prompt.setText(cur.isEmpty() ? sug + "." : cur + " " + sug + ".");
            });
            suggestions.add(chip);
        }

        JPanel promptBox = new JPanel(new BorderLayout(0, 8));
        promptBox.setOpaque(false);
        promptBox.add(promptScroll, BorderLayout.CENTER);
        promptBox.add(suggestions, BorderLayout.SOUTH);
        promptBox.setAlignmentX(Component.LEFT_ALIGNMENT);
        form.add(promptBox);
        form.add(Box.createVerticalStrut(15));

        // --- 3. Target Parameters Section ---
        JPanel paramHeader = new JPanel(new BorderLayout());
        paramHeader.setOpaque(false);
        paramHeader.add(sectionTitle("TARGET PARAMETERS"), BorderLayout.WEST);
        // Tích/bỏ tích tất cả param cùng lúc (áp cho mọi luồng tạo task vì mọi luồng đều qua dialog này).
        JPanel paramBulk = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        paramBulk.setOpaque(false);
        JButton selectAll = pillButton("Select all");
        selectAll.addActionListener(a -> setAllParams(true));
        JButton clearAll = pillButton("Clear all");
        clearAll.addActionListener(a -> setAllParams(false));
        paramBulk.add(selectAll);
        paramBulk.add(clearAll);
        paramHeader.add(paramBulk, BorderLayout.EAST);

        paramSub.setText("Pick which to fuzz (uncheck to let the agent decide):");
        paramSub.setForeground(Theme.MUTED);
        paramSub.setFont(Theme.SANS.deriveFont(11f));
        paramSub.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));

        paramsBox.setLayout(new BoxLayout(paramsBox, BoxLayout.Y_AXIS));
        paramsBox.setOpaque(false);

        JLabel addCustomParam = new JLabel("+ Add custom param...");
        addCustomParam.setForeground(Theme.MUTED2);
        addCustomParam.setFont(Theme.SANS.deriveFont(11f));
        addCustomParam.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        // Inline editor thêm custom param (ẩn mặc định): nhập tên + vị trí → thêm vào request để fuzz.
        // Param mới được chèn vào request hiện tại qua Montoya withAddedParameters → rebuild thành row (đã tích).
        Widgets.Card customEditor = new Widgets.Card(8, Theme.PANEL, Theme.BORDER2);
        customEditor.setLayout(new FlowLayout(FlowLayout.LEFT, 8, 8));
        customEditor.setVisible(false);
        customEditor.setAlignmentX(Component.LEFT_ALIGNMENT);
        customEditor.setMaximumSize(new Dimension(Integer.MAX_VALUE, 50));

        JTextField customName = new JTextField();
        field(customName);
        customName.putClientProperty("JTextField.placeholderText", "param name");
        customName.putClientProperty("FlatLaf.style", "placeholderForeground: #8C9199");
        customName.setPreferredSize(new Dimension(180, 30));

        JComboBox<String> customLoc = new JComboBox<>(new String[] {"Query", "Body", "Cookie"});
        styleComboBox(customLoc);
        customLoc.setPreferredSize(new Dimension(110, 30));

        JButton customAddBtn = Widgets.button("Add", Widgets.Kind.ACCENT);
        customAddBtn.setPreferredSize(new Dimension(70, 30));
        JButton customCancelBtn = Widgets.button("Cancel", Widgets.Kind.FLAT);
        customCancelBtn.setPreferredSize(new Dimension(82, 30));

        customEditor.add(customName);
        customEditor.add(customLoc);
        customEditor.add(customAddBtn);
        customEditor.add(customCancelBtn);

        Runnable addCustom = () -> {
            String nm = customName.getText().trim();
            if (nm.isEmpty()) {
                return;
            }
            if (current == null) {
                paramSub.setText("Pick a request first to add a custom param.");
                return;
            }
            HttpParameterType type;
            String loc = (String) customLoc.getSelectedItem();
            if ("Body".equals(loc)) {
                type = HttpParameterType.BODY;
            } else if ("Cookie".equals(loc)) {
                type = HttpParameterType.COOKIE;
            } else {
                type = HttpParameterType.URL;
            }
            try {
                current = current.withAddedParameters(HttpParameter.parameter(nm, "1", type));
                setCurrent(current); // rebuild → param mới hiện thành row (đã tích) để fuzz
            } catch (RuntimeException ex) {
                paramSub.setText("Could not add param: " + ex.getMessage());
            }
            customName.setText("");
            customEditor.setVisible(false);
        };
        customAddBtn.addActionListener(a -> addCustom.run());
        customName.addActionListener(a -> addCustom.run()); // Enter trong ô tên = Add
        customCancelBtn.addActionListener(a -> {
            customName.setText("");
            customEditor.setVisible(false);
        });
        addCustomParam.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                customEditor.setVisible(!customEditor.isVisible());
                customEditor.revalidate();
                customEditor.repaint();
                if (customEditor.isVisible()) {
                    customName.requestFocusInWindow();
                }
            }
        });

        JPanel paramsWrapper = new JPanel();
        paramsWrapper.setLayout(new BoxLayout(paramsWrapper, BoxLayout.Y_AXIS));
        paramsWrapper.setOpaque(false);
        paramHeader.setAlignmentX(Component.LEFT_ALIGNMENT);
        paramSub.setAlignmentX(Component.LEFT_ALIGNMENT);
        paramsBox.setAlignmentX(Component.LEFT_ALIGNMENT);
        addCustomParam.setAlignmentX(Component.LEFT_ALIGNMENT);
        paramsWrapper.add(paramHeader);
        paramsWrapper.add(Box.createVerticalStrut(4));
        paramsWrapper.add(paramSub);
        paramsWrapper.add(Box.createVerticalStrut(7));
        paramsWrapper.add(paramsBox);
        paramsWrapper.add(Box.createVerticalStrut(4));
        paramsWrapper.add(addCustomParam);
        paramsWrapper.add(Box.createVerticalStrut(6));
        paramsWrapper.add(customEditor);
        paramsWrapper.setAlignmentX(Component.LEFT_ALIGNMENT);

        form.add(paramsWrapper);
        form.add(Box.createVerticalStrut(15));

        // --- 4. Options / Run Mode Section ---
        form.add(sectionTitle("RUN MODE"));
        form.add(Box.createVerticalStrut(7));

        JPanel modeCards = new JPanel(new GridLayout(1, 2, 10, 0));
        modeCards.setOpaque(false);

        ModeCard autoCard = new ModeCard("Autonomous", "Runs to a result; steer or pause anytime", true);
        ModeCard interCard = new ModeCard("Interactive", "Ask before each major step", false);

        autoCard.addCardClickListener(() -> {
            isAutonomous = true;
            autoCard.setSelected(true);
            interCard.setSelected(false);
        });
        interCard.addCardClickListener(() -> {
            isAutonomous = false;
            autoCard.setSelected(false);
            interCard.setSelected(true);
        });
        modeCards.add(autoCard);
        modeCards.add(interCard);

        // Technique-scope (section TECHNIQUES ở trên) = ràng buộc cứng enforce ở controller (option A của quyết
        // định 2026-10-29) — khác chip-mềm-qua-prompt cũ đã gỡ. Research 2026-10-29: prose precedence không đáng
        // tin ⇒ hard-gate ở code mới tin cậy. Bật hết = All (prompt điều khiển như cũ, không conflict).
        JComboBox<String> dbms = new JComboBox<>(new String[] {
                "Auto-detect", "MySQL", "PostgreSQL", "MS SQL", "Oracle", "SQLite"});
        styleComboBox(dbms);

        // Session / auth: "Use request cookies" (mặc định) hoặc "Auto re-login" (chọn request đăng nhập).
        JComboBox<String> session = new JComboBox<>(new String[] {
                "Use request cookies (no re-login)", "Auto re-login when session drops"});
        styleComboBox(session);

        JPanel ds = new JPanel(new GridLayout(1, 2, 12, 0));
        ds.setOpaque(false);
        ds.add(labelled("DBMS hint", dbms));
        ds.add(labelled("Session / auth", session));

        // Login-request picker (chỉ hiện khi "Auto re-login"): chọn request LOGIN từ Proxy history.
        JComboBox<Object> loginPicker = new JComboBox<>();
        loginPicker.addItem("- none -");
        if (selectedLogin != null) {
            loginPicker.addItem(new HistoryItem(selectedLogin)); // login đã set (context menu) lên đầu
        }
        for (HistoryItem it : recentHistory()) {
            loginPicker.addItem(it);
        }
        styleComboBox(loginPicker);
        if (selectedLogin != null) {
            loginPicker.setSelectedIndex(1);
            session.setSelectedIndex(1);
        }
        loginPicker.addActionListener(e -> {
            Object it = loginPicker.getSelectedItem();
            selectedLogin = it instanceof HistoryItem ? ((HistoryItem) it).request : null;
        });

        JLabel loginHint = new JLabel("Pick the request that logs you in (POST /login). "
                + "The scan auto re-logs-in if the session drops.");
        loginHint.setForeground(Theme.MUTED);
        loginHint.setFont(Theme.SANS.deriveFont(11f));
        // Nút Clear: xoá login đã lưu (toàn cục) + đưa về "Use request cookies".
        JButton clearLogin = Widgets.button("Clear", Widgets.Kind.FLAT);
        clearLogin.addActionListener(e -> {
            if (loginHolder != null) {
                loginHolder.clear();
            }
            selectedLogin = null;
            loginPicker.setSelectedIndex(0);  // "— none —"
            session.setSelectedIndex(0);      // Use request cookies → listener tự ẩn loginWrap
        });
        JPanel pickerRow = new JPanel(new BorderLayout(8, 0));
        pickerRow.setOpaque(false);
        pickerRow.add(loginPicker, BorderLayout.CENTER);
        pickerRow.add(clearLogin, BorderLayout.EAST);

        JPanel loginWrap = new JPanel();
        loginWrap.setLayout(new BoxLayout(loginWrap, BoxLayout.Y_AXIS));
        loginWrap.setOpaque(false);
        loginWrap.setAlignmentX(Component.LEFT_ALIGNMENT);
        JPanel loginLabelled = labelled("Login request", pickerRow);
        loginLabelled.setAlignmentX(Component.LEFT_ALIGNMENT);
        loginHint.setAlignmentX(Component.LEFT_ALIGNMENT);
        loginWrap.add(Box.createVerticalStrut(8));
        loginWrap.add(loginLabelled);
        loginWrap.add(Box.createVerticalStrut(3));
        loginWrap.add(loginHint);
        loginWrap.setVisible(session.getSelectedIndex() == 1);
        session.addActionListener(e -> loginWrap.setVisible(session.getSelectedIndex() == 1));

        JPanel optionsBox = new JPanel();
        optionsBox.setLayout(new BoxLayout(optionsBox, BoxLayout.Y_AXIS));
        optionsBox.setOpaque(false);
        modeCards.setAlignmentX(Component.LEFT_ALIGNMENT);
        ds.setAlignmentX(Component.LEFT_ALIGNMENT);
        optionsBox.add(modeCards);
        optionsBox.add(Box.createVerticalStrut(10));
        optionsBox.add(ds);
        loginWrap.setMaximumSize(new Dimension(Integer.MAX_VALUE, 90));
        optionsBox.add(loginWrap);
        optionsBox.setAlignmentX(Component.LEFT_ALIGNMENT);

        form.add(optionsBox);
        form.add(Box.createVerticalStrut(15));

        // --- 4b. Techniques Section (giới hạn như sqlmap --technique; mặc định bật hết = All = agent tự chọn) ---
        form.add(sectionTitle("TECHNIQUES"));
        form.add(Box.createVerticalStrut(7));
        JLabel techSub = new JLabel("All on = let the agent choose by evidence (default). "
                + "Turn some off to restrict - e.g. only Stacked / Inline.");
        techSub.setForeground(Theme.MUTED);
        techSub.setFont(Theme.SANS.deriveFont(11f));
        techSub.setAlignmentX(Component.LEFT_ALIGNMENT);
        techSub.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
        JPanel techBox = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 6));
        techBox.setOpaque(false);
        techBox.setAlignmentX(Component.LEFT_ALIGNMENT);
        techChips.clear();
        for (Technique t : Technique.values()) {
            TechChip chip = new TechChip(t);
            techChips.add(chip);
            techBox.add(chip);
        }
        JPanel techWrap = new JPanel();
        techWrap.setLayout(new BoxLayout(techWrap, BoxLayout.Y_AXIS));
        techWrap.setOpaque(false);
        techWrap.setAlignmentX(Component.LEFT_ALIGNMENT);
        techWrap.add(techSub);
        techWrap.add(Box.createVerticalStrut(7));
        techWrap.add(techBox);
        form.add(techWrap);
        form.add(Box.createVerticalStrut(15));

        // --- 5. Budget Section ---
        form.add(sectionTitle("BUDGET"));

        // Prefill tất cả từ Settings (config chung). Dialog = override riêng cho task này; để trống/0 = tắt chiều đó.
        JTextField maxReq = new JTextField(Integer.toString(settings.maxRequests()));
        JTextField maxTok = new JTextField(Long.toString(settings.budgetTokens()));
        JTextField maxTime = new JTextField(Integer.toString(settings.maxTimeMin()));
        JTextField noProg = new JTextField(Integer.toString(settings.noProgressSteps()));
        JTextField maxAdapt = new JTextField(Integer.toString(settings.maxAdaptSteps()));
        field(maxReq, maxTok, maxTime, noProg, maxAdapt);

        JPanel budget = new JPanel(new GridLayout(3, 2, 12, 8));
        budget.setOpaque(false);
        budget.add(labelled("Max requests", maxReq));
        budget.add(labelled("Max tokens", maxTok));
        budget.add(labelled("Max time (min)", maxTime));
        budget.add(labelled("Stop if no progress (steps)", noProg));
        budget.add(labelled("Max adapt steps / technique", maxAdapt));
        budget.setAlignmentX(Component.LEFT_ALIGNMENT);

        form.add(Box.createVerticalStrut(7));
        form.add(budget);

        JScrollPane scroll = new JScrollPane(form);
        scroll.setBorder(null);
        scroll.getViewport().setBackground(Theme.PANEL2);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.getVerticalScrollBar().setUI(new BasicScrollBarUI() {
            @Override
            protected void configureScrollBarColors() {
                this.thumbColor = Theme.BORDER2;
                this.trackColor = Theme.PANEL2;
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
        root.add(scroll, BorderLayout.CENTER);

        // === Footer (58px) ===
        JLabel status = new JLabel(" ");
        status.setForeground(Theme.AMBER);
        status.setFont(Theme.SANS.deriveFont(11f));

        JPanel footer = new JPanel(new BorderLayout(8, 0));
        footer.setBackground(Theme.PANEL2);
        footer.setPreferredSize(new Dimension(Integer.MAX_VALUE, 58));
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER2),
                Theme.pad(12, 20, 12, 20)));

        JPanel footerBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        footerBtns.setOpaque(false);

        JButton cancel = Widgets.button("Cancel", Widgets.Kind.FLAT);
        cancel.setPreferredSize(new Dimension(cancel.getPreferredSize().width + 16, 30));
        cancel.addActionListener(a -> {
            if (dialog != null) {
                dialog.dispose();
            }
        });

        JButton start = Widgets.button("Start task", Widgets.Kind.ACCENT);
        start.setIcon(new NavIcon(NavIcon.Kind.PLAY, 14, Widgets.bestOn(Theme.ACCENT)));
        start.setPreferredSize(new Dimension(start.getPreferredSize().width + 16, 30));
        start.addActionListener(a -> {
            List<ParsedHttpParameter> chosen = chosenParams();
            if (current == null) {
                status.setText("No request selected.");
                return;
            }
            if (chosen.isEmpty()) {
                status.setText("Select at least one parameter to fuzz.");
                return;
            }
            ExtensionConfig cfg = ExtensionConfig.builder()
                    .budgetLimits(new BudgetGuard.Limits(
                            parseInt(maxReq.getText(), settings.maxRequests()),
                            parseLong(maxTok.getText(), settings.budgetTokens()),
                            parseInt(maxTime.getText(), 0) * 60_000L,
                            parseInt(noProg.getText(), settings.noProgressSteps())))
                    .maxAdaptSteps(parseInt(maxAdapt.getText(), settings.maxAdaptSteps()))
                    .blockDestructive(settings.blockDestructive())
                    .build();
            if (!settings.ready()) {
                status.setText("Configure an LLM provider in Settings.");
                return;
            }
            String src = (String) sourceMode.getSelectedItem();
            String sourceTag = "From Proxy history".equals(src) ? "Proxy"
                    : ("Paste raw request".equals(src) ? "Pasted" : "Request");
            StringBuilder pb = new StringBuilder(prompt.getText().trim());
            String d = (String) dbms.getSelectedItem();
            if (d != null && !"Auto-detect".equals(d)) {
                pb.append("  DBMS hint: ").append(d).append('.');
            }
            if (launcher != null) {
                // Session handling: "Auto re-login" + đã chọn login → truyền login cho task (và nhớ toàn cục).
                HttpRequest login = session.getSelectedIndex() == 1 ? selectedLogin : null;
                if (loginHolder != null && login != null) {
                    loginHolder.set(login);
                }
                // Technique-scope: bật hết (hoặc không chọn gì) = All → scope rỗng (không ràng buộc, prompt
                // điều khiển như cũ). Tắt bớt = HARD gate chỉ các kỹ thuật còn bật (sqlmap --technique).
                java.util.Set<Technique> techScope = new java.util.LinkedHashSet<>();
                for (TechChip c : techChips) {
                    if (c.isOn()) {
                        techScope.add(c.technique());
                    }
                }
                if (techScope.size() == techChips.size() || techScope.isEmpty()) {
                    techScope = java.util.Set.of();
                }
                int n = launcher.launch(current, chosen, pb.toString(), cfg, !isAutonomous, sourceTag, login,
                        techScope);
                if (n > 0) {
                    if (dialog != null) {
                        dialog.dispose();
                    }
                } else {
                    status.setText("No task started - check Burp Scope (Target→Scope) or LLM config "
                            + "(Extensions → Output/Errors).");
                }
            }
        });

        footerBtns.add(cancel);
        footerBtns.add(start);

        JPanel fCenter = new JPanel(new BorderLayout());
        fCenter.setOpaque(false);
        fCenter.add(status, BorderLayout.WEST);
        fCenter.add(footerBtns, BorderLayout.EAST);
        footer.add(fCenter, BorderLayout.CENTER);
        root.add(footer, BorderLayout.SOUTH);

        renderSource.run();
        return root;
    }

    // ---------------- source helpers ----------------

    private void setCurrent(HttpRequest r) {
        this.current = r;
        if (r != null) {
            sourcePathLabel.setText(r.method() + " " + r.pathWithoutQuery());
            sourceHostLabel.setText(" | " + r.httpService().host());
        } else {
            sourcePathLabel.setText("None");
            sourceHostLabel.setText("");
        }
        rebuildParams();
    }

    private void rebuildParams() {
        paramsBox.removeAll();
        paramRows.clear();
        if (current == null) {
            JLabel muted = new JLabel("Pick a request to detect parameters.");
            muted.setForeground(Theme.MUTED);
            muted.setFont(Theme.SANS);
            paramsBox.add(muted);
        } else {
            List<ParsedHttpParameter> params = current.parameters();
            // Intruder: chỉ áp insertion-point cho đúng request prefill từ context-menu.
            boolean intruder = insertionParams != null && current == prefill;
            if (intruder) {
                paramSub.setText("From Intruder insertion points - fuzz only these:");
            } else {
                paramSub.setText(params.size() + " param" + (params.size() == 1 ? "" : "s")
                        + " detected - pick which to fuzz (uncheck to let the agent decide):");
            }
            if (params.isEmpty()) {
                JLabel muted = new JLabel("No parameters found in this request.");
                muted.setForeground(Theme.MUTED);
                muted.setFont(Theme.SANS);
                paramsBox.add(muted);
            } else {
                for (ParsedHttpParameter p : params) {
                    ParamRow row;
                    if (intruder) {
                        boolean in = insertionParams.contains(p.name());
                        row = new ParamRow(p, in ? "from Intruder" : "not in insertion points", !in, in);
                    } else {
                        row = new ParamRow(p, null, false, true);
                    }
                    paramRows.add(row);
                    paramsBox.add(row);
                    paramsBox.add(Box.createVerticalStrut(7));
                }
            }
        }
        paramsBox.revalidate();
        paramsBox.repaint();
        paramSub.revalidate();
        paramSub.repaint();
        if (paramSub.getParent() != null) {
            paramSub.getParent().revalidate();
        }
    }

    /** Tích/bỏ tích tất cả ParamRow (nút Select all / Clear all). Bỏ qua row bị disable (ngoài insertion-point). */
    private void setAllParams(boolean selected) {
        for (ParamRow pr : paramRows) {
            pr.setSelected(selected);
        }
    }

    private List<ParsedHttpParameter> chosenParams() {
        List<ParsedHttpParameter> out = new ArrayList<>();
        for (ParamRow pr : paramRows) {
            if (pr.isSelected()) {
                out.add(pr.param);
            }
        }
        return out;
    }

    private List<HistoryItem> recentHistory() {
        List<HistoryItem> out = new ArrayList<>();
        try {
            if (api != null && api.proxy() != null) {
                List<ProxyHttpRequestResponse> hist = api.proxy().history();
                int from = Math.max(0, hist.size() - 60);
                for (int i = hist.size() - 1; i >= from; i--) {
                    HttpRequest r = hist.get(i).finalRequest();
                    if (r != null && r.hasParameters()) {
                        out.add(new HistoryItem(r));
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // proxy history không khả dụng
        }
        return out;
    }

    private HttpRequest parseRaw(String rawText) {
        if (rawText == null || rawText.isBlank()) {
            return null;
        }
        try {
            String host = null;
            for (String line : rawText.split("\\R")) {
                String l = line.trim();
                if (l.toLowerCase(Locale.ROOT).startsWith("host:")) {
                    host = l.substring(5).trim();
                    break;
                }
            }
            if (host == null || host.isEmpty()) {
                sourcePathLabel.setText("Paste request must include a Host header.");
                return null;
            }
            int port = 443;
            boolean secure = true;
            int colon = host.indexOf(':');
            if (colon > 0) {
                try {
                    port = Integer.parseInt(host.substring(colon + 1).trim());
                } catch (NumberFormatException ignored) {
                    port = 443;
                }
                host = host.substring(0, colon).trim();
                secure = port != 80;
            }
            HttpService svc = HttpService.httpService(host, port, secure);
            return HttpRequest.httpRequest(svc, rawText);
        } catch (RuntimeException e) {
            sourcePathLabel.setText("Parse error: " + e.getMessage());
            return null;
        }
    }

    // ---------------- component helpers ----------------

    private static JLabel sectionTitle(String title) {
        JLabel l = new JLabel(title.toUpperCase(Locale.ROOT));
        l.setForeground(Theme.MUTED2);
        l.setFont(Theme.SANS_BOLD.deriveFont(11f));
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        return l;
    }

    private static JPanel labelled(String label, JComponent fieldComp) {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setOpaque(false);
        JLabel l = new JLabel(label);
        l.setForeground(Theme.MUTED);
        l.setFont(Theme.SANS.deriveFont(11f));
        p.add(l, BorderLayout.NORTH);
        p.add(fieldComp, BorderLayout.CENTER);
        return p;
    }

    private static void field(JComponent... comps) {
        for (JComponent f : comps) {
            f.setBackground(Theme.PANEL);
            f.setForeground(Theme.TEXT);
            f.setFont(Theme.SANS);
            // Bo tròn vừa qua FlatLaf (Burp): arc=8 (khớp card) — không dùng roundRect (roundRect = bo tối đa →
            // field ngắn thành pill, tròn quá). Viền màu theme thay LineBorder vuông. Padding qua margin (text).
            f.putClientProperty("FlatLaf.style", "arc: 8; borderColor: " + Widgets.hex(Theme.BORDER2)
                    + "; focusedBorderColor: " + Widgets.hex(Theme.ACCENT));
            if (f instanceof JTextComponent) {
                ((JTextComponent) f).setCaretColor(Theme.TEXT);
                ((JTextComponent) f).setMargin(new java.awt.Insets(5, 8, 5, 8));
            }
        }
    }

    private static void styleComboBox(JComboBox<?> box) {
        Forms.styleComboBox(box, Theme.PANEL);
    }

    private static JButton pillButton(String text) {
        return new JButton(text) {
            private boolean hover;
            {
                setContentAreaFilled(false);
                setOpaque(false); // FlatLaf (Burp): opaque → hộp nền vuông tối dưới nền tự vẽ
                setBorderPainted(false);
                setFocusPainted(false);
                setFont(Theme.SANS.deriveFont(11f));
                setForeground(Theme.TEXT);
                Widgets.lockTextColor(this); // suggestion chip — giữ chữ sáng khi nhấn/giữ
                setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                setBorder(Theme.pad(3, 10, 3, 10));
                addMouseListener(new MouseAdapter() {
                    @Override
                    public void mouseEntered(MouseEvent e) {
                        hover = true;
                        repaint();
                    }
                    @Override
                    public void mouseExited(MouseEvent e) {
                        hover = false;
                        repaint();
                    }
                });
            }
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(hover ? Widgets.mix(Theme.BUTTON_SECONDARY_BG, Theme.TEXT, 0.08) : Theme.BUTTON_SECONDARY_BG);
                g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
                g2.setColor(hover ? Theme.BORDER : Theme.BORDER2);
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
                g2.dispose();
                super.paintComponent(g);
            }
        };
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s.trim().replace(",", ""));
        } catch (RuntimeException e) {
            return def;
        }
    }

    private static long parseLong(String s, long def) {
        try {
            return Long.parseLong(s.trim().replace(",", ""));
        } catch (RuntimeException e) {
            return def;
        }
    }

    // ---------------- Custom Subcomponents ----------------

    /** Card chọn Run mode (Autonomous / Interactive). */
    private static final class ModeCard extends JPanel {
        private final String title;
        private final String desc;
        private boolean selected;
        private boolean hover;
        private final List<Runnable> clickListeners = new ArrayList<>();

        ModeCard(String title, String desc, boolean selected) {
            this.title = title;
            this.desc = desc;
            this.selected = selected;
            setLayout(new BorderLayout(8, 0));
            setOpaque(false);
            setBorder(Theme.pad(9, 10, 9, 10));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

            JComponent radioDot = new JComponent() {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL,
                            RenderingHints.VALUE_STROKE_PURE);
                    // Căn giữa chính xác cả 2 trục bằng hình học float (tránh lệch nửa-pixel của drawOval int).
                    double cx = getWidth() / 2.0;
                    double cy = getHeight() / 2.0;
                    double ring = 14.0;
                    if (ModeCard.this.selected) {
                        g2.setColor(Theme.BLUE);
                        g2.setStroke(new BasicStroke(2.0f));
                        g2.draw(new java.awt.geom.Ellipse2D.Double(cx - ring / 2, cy - ring / 2, ring, ring));
                        double dot = 6.0; // chấm trong đồng tâm với ring
                        g2.fill(new java.awt.geom.Ellipse2D.Double(cx - dot / 2, cy - dot / 2, dot, dot));
                    } else {
                        g2.setColor(hover ? Theme.TEXT : Theme.MUTED2);
                        g2.setStroke(new BasicStroke(1.8f));
                        g2.draw(new java.awt.geom.Ellipse2D.Double(cx - ring / 2, cy - ring / 2, ring, ring));
                    }
                    g2.dispose();
                }
            };
            radioDot.setPreferredSize(new Dimension(20, 20));
            add(radioDot, BorderLayout.WEST);

            JPanel textCol = new JPanel(new GridLayout(2, 1, 0, 2));
            textCol.setOpaque(false);

            JLabel tLbl = new JLabel(title);
            tLbl.setFont(Theme.SANS_BOLD);
            tLbl.setForeground(Theme.TEXT);

            JLabel dLbl = new JLabel(desc);
            dLbl.setFont(Theme.SANS.deriveFont(11f));
            dLbl.setForeground(Theme.MUTED);

            textCol.add(tLbl);
            textCol.add(dLbl);

            add(textCol, BorderLayout.CENTER);

            attachListeners(this);
            attachListeners(radioDot);
            attachListeners(textCol);
            attachListeners(tLbl);
            attachListeners(dLbl);
        }

        private void attachListeners(Component c) {
            c.addMouseListener(new MouseAdapter() {
                @Override
                public void mouseClicked(MouseEvent e) {
                    for (Runnable r : clickListeners) {
                        r.run();
                    }
                }
                @Override
                public void mouseEntered(MouseEvent e) {
                    hover = true;
                    repaint();
                }
                @Override
                public void mouseExited(MouseEvent e) {
                    hover = false;
                    repaint();
                }
            });
            c.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }

        void addCardClickListener(Runnable r) {
            clickListeners.add(r);
        }

        void setSelected(boolean s) {
            this.selected = s;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            double w = getWidth();
            double h = getHeight();
            Color bg = selected ? Theme.CARD_SELECTED_BG
                    : (hover ? Widgets.mix(Theme.PANEL, Theme.TEXT, 0.04) : Theme.PANEL);
            Color bd = selected ? Theme.CARD_SELECTED_BORDER : (hover ? Theme.BORDER : Theme.BORDER2);
            g2.setColor(bg);
            g2.fill(new java.awt.geom.RoundRectangle2D.Double(0, 0, w, h, 8, 8));
            g2.setColor(bd);
            g2.draw(new java.awt.geom.RoundRectangle2D.Double(0.5, 0.5, w - 1, h - 1, 8, 8));
            g2.dispose();
            super.paintComponent(g);
        }
    }

    /**
     * Chip toggle một kỹ thuật (giới hạn như sqlmap {@code --technique}). Bật = nền ACCENT; tắt = nền phụ.
     * Mặc định bật (All on = không ràng buộc). Tự vẽ để đồng bộ Theme (Dark/Light), không dùng JCheckBox default.
     */
    private static final class TechChip extends JButton {
        private final Technique technique;
        private boolean on = true;
        private boolean hover;

        TechChip(Technique t) {
            super(t.displayName());
            this.technique = t;
            setContentAreaFilled(false);
            setOpaque(false); // FlatLaf (Burp): opaque → hộp nền vuông tối dưới nền tự vẽ
            setBorderPainted(false);
            setFocusPainted(false);
            setFont(Theme.SANS.deriveFont(11f));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setBorder(Theme.pad(4, 12, 4, 12));
            updateFg();
            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseClicked(MouseEvent e) {
                    on = !on;
                    updateFg();
                    repaint();
                }
                @Override
                public void mouseEntered(MouseEvent e) {
                    hover = true;
                    repaint();
                }
                @Override
                public void mouseExited(MouseEvent e) {
                    hover = false;
                    repaint();
                }
            });
        }

        Technique technique() {
            return technique;
        }

        boolean isOn() {
            return on;
        }

        private void updateFg() {
            setForeground(on ? Widgets.bestOn(Theme.ACCENT) : Theme.MUTED);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Color bg = on ? Theme.ACCENT
                    : (hover ? Widgets.mix(Theme.BUTTON_SECONDARY_BG, Theme.TEXT, 0.08)
                            : Theme.BUTTON_SECONDARY_BG);
            g2.setColor(bg);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
            g2.setColor(on ? Theme.ACCENT : Theme.BORDER2);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    /** Card một dòng tham số mục tiêu với checkbox bo góc, tên mono, vị trí và tag auth. */
    private static final class ParamRow extends JPanel {
        private final ParsedHttpParameter param;
        private boolean selected;
        private final boolean disabled;
        private boolean hover;

        ParamRow(ParsedHttpParameter p, String rightBadge, boolean disabled, boolean initSelected) {
            this.param = p;
            this.disabled = disabled;
            this.selected = initSelected && !disabled;
            setLayout(new BorderLayout(10, 0));
            setOpaque(false);
            setBorder(Theme.pad(7, 10, 7, 10));
            setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));
            if (!disabled) {
                setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            }

            // alignOnBaseline: căn "name" (mono) và "type" (sans nhỏ) theo ĐƯỜNG chân chữ → không lệch dọc.
            FlowLayout leftLayout = new FlowLayout(FlowLayout.LEFT, 8, 0);
            leftLayout.setAlignOnBaseline(true);
            JPanel left = new JPanel(leftLayout);
            left.setOpaque(false);

            JLabel box = new JLabel() {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL,
                            RenderingHints.VALUE_STROKE_PURE);
                    // Ô căn giữa trong label (cả 2 trục) bằng hình học float → thẳng hàng với chữ, không lệch.
                    double s = 16.0;
                    double x = (getWidth() - s) / 2.0;
                    double y = (getHeight() - s) / 2.0;
                    if (selected) {
                        g2.setColor(Theme.ACCENT);
                        g2.fill(new java.awt.geom.RoundRectangle2D.Double(x, y, s, s, 5, 5));
                        g2.setColor(Widgets.bestOn(Theme.ACCENT));
                        g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        // Checkmark cân, căn giữa trong ô (tỉ lệ theo cạnh ô).
                        java.awt.geom.Path2D.Double chk = new java.awt.geom.Path2D.Double();
                        chk.moveTo(x + s * 0.26, y + s * 0.52);
                        chk.lineTo(x + s * 0.44, y + s * 0.70);
                        chk.lineTo(x + s * 0.75, y + s * 0.31);
                        g2.draw(chk);
                    } else {
                        g2.setColor(Theme.PANEL);
                        g2.fill(new java.awt.geom.RoundRectangle2D.Double(x, y, s, s, 5, 5));
                        g2.setColor(disabled ? Theme.BORDER : (hover ? Theme.BORDER : Theme.BORDER2));
                        g2.setStroke(new BasicStroke(1.2f));
                        g2.draw(new java.awt.geom.RoundRectangle2D.Double(x + 0.5, y + 0.5, s - 1, s - 1, 5, 5));
                    }
                    g2.dispose();
                }
            };
            box.setPreferredSize(new Dimension(18, 18));

            JLabel name = new JLabel(p.name());
            name.setForeground(disabled ? Theme.MUTED2 : Theme.TEXT);
            name.setFont(Theme.MONO);

            JLabel type = new JLabel(p.type().name().toLowerCase(Locale.ROOT));
            type.setForeground(Theme.MUTED2);
            type.setFont(Theme.SANS.deriveFont(11f));

            left.add(box);
            left.add(name);
            left.add(type);
            add(left, BorderLayout.WEST);

            String badge = rightBadge;
            if (badge == null) {
                String n = p.name().toLowerCase(Locale.ROOT);
                if (n.contains("user") || n.contains("pass") || n.contains("auth") || n.contains("login")
                        || n.contains("token") || n.contains("session")) {
                    badge = "auth";
                }
            }
            JComponent badgeComp = null;
            if (badge != null) {
                Color badgeColor = "from Intruder".equals(badge) ? Theme.ACCENT : Theme.MUTED;
                JComponent badgeChip = Widgets.pill(badge, badgeColor);
                // Pill mặc định SANS_BOLD 14 → to hơn tên param (MONO 13) + type (SANS 11). Hạ về 11 cho
                // cân với dòng, pill vẫn tự tính lại preferredSize theo font mới.
                badgeChip.setFont(Theme.SANS_BOLD.deriveFont(11f));
                JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
                east.setOpaque(false);
                east.add(badgeChip);
                add(east, BorderLayout.EAST);
                badgeComp = east;
            }

            if (!disabled) {
                MouseAdapter ma = new MouseAdapter() {
                    @Override
                    public void mouseClicked(MouseEvent e) {
                        selected = !selected;
                        repaint();
                    }
                    @Override
                    public void mouseEntered(MouseEvent e) {
                        hover = true;
                        repaint();
                    }
                    @Override
                    public void mouseExited(MouseEvent e) {
                        hover = false;
                        repaint();
                    }
                };
                attachListeners(this, ma);
                attachListeners(left, ma);
                attachListeners(box, ma);
                attachListeners(name, ma);
                attachListeners(type, ma);
                if (badgeComp != null) {
                    attachListeners(badgeComp, ma);
                }
            }
        }

        private void attachListeners(Component c, MouseAdapter ma) {
            c.addMouseListener(ma);
            if (!disabled) {
                c.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            }
        }

        boolean isSelected() {
            return selected;
        }

        /** Đặt trạng thái tích (Select all/Clear all); bỏ qua row disable. Repaint để ô checkbox vẽ lại. */
        void setSelected(boolean v) {
            if (!disabled && selected != v) {
                selected = v;
                repaint();
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            double w = getWidth();
            double hh = getHeight();
            g2.setColor(hover && !disabled ? Widgets.mix(Theme.PANEL, Theme.TEXT, 0.04) : Theme.PANEL);
            g2.fill(new java.awt.geom.RoundRectangle2D.Double(0, 0, w, hh, 8, 8));
            g2.setColor(hover && !disabled ? Theme.BORDER : Theme.BORDER2);
            g2.draw(new java.awt.geom.RoundRectangle2D.Double(0.5, 0.5, w - 1, hh - 1, 8, 8));
            g2.dispose();
            super.paintComponent(g);
        }
    }

    private static final class HistoryItem {
        final HttpRequest request;

        HistoryItem(HttpRequest r) {
            this.request = r;
        }

        @Override
        public String toString() {
            return request.method() + " " + request.pathWithoutQuery() + "  |  "
                    + request.httpService().host();
        }
    }

    private static final class FormPanel extends JPanel implements Scrollable {
        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }
        @Override
        public int getScrollableUnitIncrement(Rectangle visibleRect, int orientation, int direction) {
            return 16;
        }
        @Override
        public int getScrollableBlockIncrement(Rectangle visibleRect, int orientation, int direction) {
            return 64;
        }
        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }
        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }
    }
}
