package com.llm.injection.fuzzer.ui;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import com.llm.injection.fuzzer.ui.theme.Dialogs;
import com.llm.injection.fuzzer.ui.theme.Forms;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableModel;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.llm.injection.fuzzer.config.SecretStore;
import com.llm.injection.fuzzer.core.event.FindingRecordedEvent;
import com.llm.injection.fuzzer.core.event.PhaseChangedEvent;
import com.llm.injection.fuzzer.core.event.TaskEvent;
import com.llm.injection.fuzzer.core.event.TaskEventBus;
import com.llm.injection.fuzzer.core.event.TokenUsageEvent;
import com.llm.injection.fuzzer.core.task.TaskManager;
import com.llm.injection.fuzzer.http.RequestLog;
import com.llm.injection.fuzzer.memory.KnowledgeBase;
import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.model.Task;
import com.llm.injection.fuzzer.report.ReportExporter;
import com.llm.injection.fuzzer.ui.theme.NavIcon;
import com.llm.injection.fuzzer.ui.theme.Theme;
import com.llm.injection.fuzzer.ui.theme.Widgets;

/**
 * Giao diện extension: sub-tab trên cùng
 * <b>Tasks · Memory · Settings</b> + toggle Light/Dark. Tasks = danh sách (trái) + chi tiết (phải:
 * step-rail pha, trace "Task summary", findings). Component vẽ tay trong {@link Widgets}. Lắng nghe
 * {@link TaskEventBus}.
 */
public final class MainTab {

    private static final String[] PHASES = {
            "Recon", "Select", "Probe", "Interpret", "Adapt", "Confirm", "Decide", "Report"};

    private final JPanel root = new JPanel(new BorderLayout());
    private final CardLayout cards = new CardLayout();
    private final JPanel cardHost = new JPanel(cards);
    private String currentCard = "Tasks";
    private JPanel subTabBar;

    private final TaskManager taskManager;
    private final AgentSettings settings;
    private final SecretStore secrets;
    private final RequestLog requestLog;
    private final KnowledgeBase knowledgeBase;

    private Runnable onNewTask; // mở New-task dialog (BurpExtension cấp)
    private com.llm.injection.fuzzer.core.task.TaskControls controls; // pause/resume/finish
    private java.util.function.BiConsumer<String, String> sendToRepeater; // (host, raw)
    private java.util.function.BiConsumer<String, String> sendToIntruder; // (host, raw)
    private java.util.function.BiConsumer<String, Integer> onRerun; // cơ chế 1: tạo TASK mới (taskId, extraRequests)
    private java.util.function.BiConsumer<String, Integer> onRerunInPlace; // cơ chế 2: chạy lại chính task đó
    private java.util.function.Consumer<Finding> onReportIssue; // report to Burp issues
    private TaskEventBus bus;
    private final Map<String, com.llm.injection.fuzzer.core.event.ApprovalRequestedEvent> pendingApproval =
            new LinkedHashMap<>();

    private final Map<String, TaskRuntime> runtimes = new LinkedHashMap<>();
    private String selectedTaskId;
    private boolean showLogger;
    private Finding openFinding; // khi xem chi tiết 1 finding
    private long selectedAttemptSeq = -1; // giữ row Logger đang chọn qua các lần rebuild real-time
    private boolean taskListCollapsed; // thu gọn danh sách task (nút ‹/›)
    private JSplitPane taskSplit;
    private boolean taskSummaryExpanded; // dải "Task summary" mở/thu gọn
    private boolean sortBySeverity = true; // sắp findings theo severity (vs thứ tự tìm thấy)
    private String selectedRailKey; // bước rail người dùng chọn (cuộn + highlight)
    private String progressNotice; // thanh thông báo dưới status / khi click bước

    // Containers rebuilt per selection/refresh.
    private final JPanel taskListBody = new JPanel();
    // CardLayout: mỗi task = 1 card giữ luôn gắn (mount 1 lần) → chuyển task = show() (không gỡ/gắn lại
    // editor Burp gốc, vốn nặng) → tức thì. Chỉ dựng lại card khi cấu trúc task đổi (đang chạy cập nhật).
    private final JPanel detailHost = new JPanel(new java.awt.CardLayout());
    // Search field bo góc tròn (tự vẽ nền + viền → LAF-independent, không phụ thuộc FlatLaf).
    private final JTextField taskSearch = new JTextField() {
        private static final int ARC = 12;

        @Override
        protected void paintComponent(java.awt.Graphics g) {
            java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
            g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(getBackground());
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, ARC, ARC);
            g2.dispose();
            super.paintComponent(g); // text/caret/placeholder vẽ lên trên nền bo tròn
        }

        @Override
        protected void paintBorder(java.awt.Graphics g) {
            java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
            g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(com.llm.injection.fuzzer.ui.theme.Theme.BORDER2);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, ARC, ARC);
            g2.dispose();
        }
    };

    // Logger.
    private final DefaultTableModel logModel = roModel(
            new Object[] {"#", "Method", "Host/URL", "Status", "ms"});
    // Memory/Settings tách sang panel riêng.
    private com.llm.injection.fuzzer.ui.memory.MemoryPanel memoryPanel;

    // Editor HTTP gốc của Burp (Pretty/Raw/Hex/Inspector) cho Request/Response — null khi headless (test).
    private UserInterface burpUi;
    // Editor Burp gốc riêng theo key "taskId:ctx" (ctx = phase gửi / LOG / CONF) → nhiều view/bảng
    // req/resp cùng lúc + cache view theo task không xung đột (editor gốc không ở 2 nơi cùng lúc).
    private final Map<String, HttpRequestEditor> phaseReqEditors = new LinkedHashMap<>();
    private final Map<String, HttpResponseEditor> phaseRespEditors = new LinkedHashMap<>();

    // Đồng hồ real-time: cập nhật Time/req/token mỗi giây khi task RUNNING (không rebuild → không nháy).
    private javax.swing.Timer clockTimer;
    private JLabel liveStatus; // dòng status "N finding · x/max req · k tok · m:ss"
    private JLabel liveFooter; // counter góc phải "Req .. Tokens .. Time .."
    // Value-label của Task-summary tiles → cập nhật realtime mỗi giây (đồng bộ với top bar/footer).
    private JLabel sumFindingsVal;
    private JLabel sumReqVal;
    private JLabel sumTokVal;
    private JLabel sumTimeVal;

    // Render: gộp event (coalesce) + giãn cách (throttle) để EDT rảnh → chuyển task mượt khi đang quét.
    private static final int MIN_RENDER_GAP_MS = 250; // 2 lần vẽ do-event cách nhau tối thiểu
    private boolean renderScheduled;             // đã hẹn 1 lần vẽ gộp chưa (gom burst event → 1 render)
    private long lastRenderMs;                   // mốc lần refreshTasks gần nhất (để giãn cách)
    private javax.swing.Timer renderTimer;       // trailing timer khi chưa đủ giãn cách
    private JScrollPane progressContentScroll;   // scroll content của progress view hiện tại
    private int savedContentScroll;              // vị trí cuộn đã lưu (khôi phục sau render)
    private boolean contentWasAtBottom = true;   // đang ở đáy → bám (tail-follow) content mới
    private boolean taskJustSwitched;            // vừa đổi task → không giữ scroll của task cũ
    private int timelineWindowExtra;             // "load earlier" theo khối: số mục timeline mở thêm ngoài WINDOW cơ bản
    private String lastDetailSig = "";           // chữ ký cấu trúc view đang hiện → bỏ qua rebuild thừa
    private String lastTaskListSig = "";          // chữ ký cấu trúc task list → bỏ qua dựng lại list thừa
    private String shownDetailKey = "";          // task id của view đang hiện trong detailHost
    private final Map<String, JComponent> detailViewCache = new LinkedHashMap<>(); // view dựng sẵn/task
    // Label "live" (status/footer/summary tiles) của từng task → khi switch (show cached, không rebuild) phải
    // trỏ lại các field đơn về label của task đang hiện, nếu không đồng hồ 1Hz update nhầm label task khác
    // (bug: card nhảy số nhưng header/footer task đang xem đóng băng). [status,footer,sumFind,sumReq,sumTok,sumTime]
    private final Map<String, JLabel[]> liveLabels = new LinkedHashMap<>();
    // Incremental card counter: label "x/max req" của mỗi card → đồng hồ 1Hz chỉ setText tại chỗ (không rebuild
    // cả list mỗi giây = hết churn/chớp). Rebuild chỉ khi cấu trúc list đổi (thêm/xoá/đổi trạng thái/finding).
    private final Map<String, JLabel> cardReqLabels = new LinkedHashMap<>();
    private final Map<String, String> detailViewSig = new LinkedHashMap<>();        // chữ ký của view cache/task
    private final Map<String, String> cardShellSig = new LinkedHashMap<>();         // chữ ký khung của card/task
    private final Map<String, String> cardTimelineSig = new LinkedHashMap<>();      // chữ ký dòng thời gian của card/task
    private final Map<String, JScrollPane> taskContentScroll = new LinkedHashMap<>(); // scroll content/task

    public MainTab(TaskManager taskManager, TaskEventBus events, AgentSettings settings) {
        this(taskManager, events, settings, null, null, null);
    }

    public MainTab(TaskManager taskManager, TaskEventBus events, AgentSettings settings,
            SecretStore secrets) {
        this(taskManager, events, settings, secrets, null, null);
    }

    public MainTab(TaskManager taskManager, TaskEventBus events, AgentSettings settings,
            SecretStore secrets, RequestLog requestLog, KnowledgeBase knowledgeBase) {
        this.taskManager = taskManager;
        this.settings = settings;
        this.secrets = secrets;
        this.requestLog = requestLog;
        this.knowledgeBase = knowledgeBase;
        this.bus = events;
        Theme.setMode(Theme.Mode.parse(settings.themeMode()));

        taskSearch.getDocument().addDocumentListener(simple(this::refreshTasks));

        rebuild();
        events.register(e -> SwingUtilities.invokeLater(() -> onEvent(e)));

        // Đồng hồ 1Hz: khi task đang chạy, cập nhật Time/req/token theo thời gian thực (giữa các LLM call).
        clockTimer = new javax.swing.Timer(1000, e -> tickClock());
        clockTimer.setRepeats(true);
        clockTimer.start();
    }

    /**
     * Gộp event → vẽ giãn cách: nhiều event dồn dập chỉ vẽ một lần, và 2 lần vẽ cách nhau ít nhất
     * {@link #MIN_RENDER_GAP_MS}. Khi đang xem task chạy, detail dựng lại mỗi event (re-parent editor Burp)
     * làm EDT bận liên tục → click rời/chuyển task bị dồn hàng → khựng. Giãn cách giữ EDT rảnh → chuyển
     * task mượt. Click chuyển task gọi refreshTasks trực tiếp (không qua đây) nên luôn tức thì.
     * Leading-edge (vẽ ngay nếu đã đủ cách) + trailing Timer (gom nốt) → không bỏ lỡ cập nhật cuối.
     */
    private void scheduleRender() {
        if (renderScheduled) {
            return;
        }
        renderScheduled = true;
        long gap = System.currentTimeMillis() - lastRenderMs;
        if (gap >= MIN_RENDER_GAP_MS) {
            SwingUtilities.invokeLater(this::doScheduledRender); // đủ cách → vẽ ngay
        } else {
            int delay = (int) (MIN_RENDER_GAP_MS - gap);
            if (renderTimer != null) {
                renderTimer.stop();
            }
            renderTimer = new javax.swing.Timer(delay, e -> doScheduledRender());
            renderTimer.setRepeats(false);
            renderTimer.start();
        }
    }

    private void doScheduledRender() {
        if (renderTimer != null) {
            renderTimer.stop();
            renderTimer = null;
        }
        renderScheduled = false;
        refreshTasks();
    }

    public Component component() {
        return root;
    }

    /** Hành động mở New-task dialog (BurpExtension gắn; null → hiện hướng dẫn). */
    public void onNewTask(Runnable action) {
        this.onNewTask = action;
    }

    /**
     * Chạy trên EDT (đồng bộ). App thật luôn gọi UI trên EDT; các hook test dưới đây được test gọi từ
     * luồng test → bọc để khớp app thật (render một luồng, không đua luồng làm hỏng CardLayout).
     */
    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(r);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } catch (java.lang.reflect.InvocationTargetException ex) {
            throw new RuntimeException(ex.getCause());
        }
    }

    public void testShowLogger(boolean show) {
        onEdt(() -> {
            this.showLogger = show;
            renderDetail();
        });
    }

    public void testOpenFinding(Finding f) {
        onEdt(() -> {
            this.openFinding = f;
            renderDetail();
        });
    }

    public void testCollapseTaskList(boolean collapsed) {
        onEdt(() -> {
            if (collapsed != taskListCollapsed) {
                toggleTaskList();
            }
        });
    }

    public void testSelectRail(String key) {
        onEdt(() -> {
            this.selectedRailKey = key;
            renderDetail();
        });
    }

    public void testShowCard(String card) {
        onEdt(() -> {
            this.currentCard = card;
            cards.show(cardHost, card);
            if ("Memory".equals(card)) {
                refreshMemory();
            }
        });
    }

    public void testToggleTheme() {
        onEdt(() -> {
            Theme.toggle();
            rebuild();
        });
    }

    public void onControls(com.llm.injection.fuzzer.core.task.TaskControls c) {
        this.controls = c;
    }

    /** Gắn gửi tới Repeater: (host, raw request). */
    public void onSendToRepeater(java.util.function.BiConsumer<String, String> cb) {
        this.sendToRepeater = cb;
    }

    public void onSendToIntruder(java.util.function.BiConsumer<String, String> cb) {
        this.sendToIntruder = cb;
    }

    /** Gắn UserInterface của Burp → Request/Response hiển thị bằng editor gốc (Pretty/Raw/Hex/Inspector). */
    public void onBurpUi(UserInterface ui) {
        this.burpUi = ui;
    }

    public void onRerun(java.util.function.BiConsumer<String, Integer> cb) {
        this.onRerun = cb;
    }

    public void onRerunInPlace(java.util.function.BiConsumer<String, Integer> cb) {
        this.onRerunInPlace = cb;
    }

    /**
     * Cơ chế 1 — Re-run thành TASK mới: giữ task cũ làm lịch sử, tạo task khác từ request/param/prompt gốc.
     * {@code extraRequests}>0 = tăng budget.
     */
    private void doRerun(Task t, int extraRequests) {
        if (onRerun != null) {
            onRerun.accept(t.id(), extraRequests);
        } else {
            Dialogs.message(root, "Re-run",
                    "Right-click the original request (Proxy/Repeater) → Scan with LLM Injection Fuzzer to re-run.",
                    Dialogs.Kind.INFO);
        }
    }

    /**
     * Cơ chế 2 — Re-run tại chỗ: chạy lại chính task đang dang dở (stopped/failed/budget) trên cùng id,
     * không tạo task mới. Xoá runtime UI của task (trace/steps/attempts/counter) để timeline dựng lại từ đầu.
     */
    private void doRerunInPlace(Task t, int extraRequests) {
        if (onRerunInPlace == null) {
            doRerun(t, extraRequests); // không nối được cơ chế tại chỗ → lui về tạo task mới
            return;
        }
        // Reset runtime + cache view của task này để timeline/counter bắt đầu lại sạch (event mới sẽ nạp lại).
        runtimes.put(t.id(), new TaskRuntime());
        evictTask(t.id());
        progressNotice = "";
        selectedRailKey = null;
        openFinding = null;
        onRerunInPlace.accept(t.id(), extraRequests);
        refreshTasks();
    }

    /** Gắn report finding sang Burp issues. */
    public void onReportIssue(java.util.function.Consumer<Finding> cb) {
        this.onReportIssue = cb;
    }

    // ---------------- Rebuild (theme + structure) ----------------

    private void rebuild() {
        // Đổi theme → màu bắt ở lúc BUILD nên card đã cache (CardLayout) còn màu cũ. Xoá cache + card để
        // dựng lại toàn bộ với bảng màu mới (editor Burp tự theo theme của Burp nên giữ, chỉ re-parent).
        detailViewCache.clear();
        liveLabels.clear();
        cardReqLabels.clear();
        detailViewSig.clear();
        cardShellSig.clear();
        cardTimelineSig.clear();
        taskContentScroll.clear();
        detailHost.removeAll();
        shownDetailKey = "";
        lastDetailSig = "";
        lastTaskListSig = "";
        root.removeAll();
        root.setBackground(Theme.BG);
        subTabBar = subTabBar();
        root.add(subTabBar, BorderLayout.NORTH);
        cardHost.setBackground(Theme.BG);
        cardHost.removeAll();
        cardHost.add(tasksCard(), "Tasks");
        memoryPanel = new com.llm.injection.fuzzer.ui.memory.MemoryPanel(knowledgeBase,
                all -> writeReport(all, "llm-injection-fuzzer-memory.json"));
        cardHost.add(memoryPanel.component(), "Memory");
        cardHost.add(new com.llm.injection.fuzzer.ui.settings.SettingsPanel(settings, secrets,
                () -> openCard("Tasks")).component(), "Settings");
        root.add(cardHost, BorderLayout.CENTER);
        cards.show(cardHost, currentCard);
        refreshTasks();
        refreshMemory();
        root.revalidate();
        root.repaint();
    }

    // ---------------- Sub-tab bar (⊞ Tasks  🗄 Memory  ...  ⚙ Settings) ----------------

    private JPanel subTabBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(Theme.PANEL);
        bar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 0));
        left.setOpaque(false);
        left.add(subTab("Tasks", "Tasks", NavIcon.Kind.TASKS));
        left.add(subTab("Memory", "Memory", NavIcon.Kind.MEMORY));
        bar.add(left, BorderLayout.WEST);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 2, 0));
        right.setOpaque(false);
        boolean dark = Theme.mode() == Theme.Mode.DARK;
        JButton theme = Widgets.button(dark ? "Dark" : "Light", Widgets.Kind.GHOST);
        theme.setIcon(new NavIcon(dark ? NavIcon.Kind.MOON : NavIcon.Kind.SUN, 15, Theme.MUTED2));
        theme.setIconTextGap(6);
        theme.addActionListener(a -> {
            Theme.toggle();
            settings.themeMode(Theme.mode().key());
            settings.saveTo(secrets);
            rebuild();
        });
        right.add(theme);
        right.add(subTab("Settings", "Settings", NavIcon.Kind.SETTINGS));
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    private JComponent subTab(String text, String card, NavIcon.Kind kind) {
        boolean active = card.equals(currentCard);
        JButton b = new JButton(text) {
            private boolean hover;
            {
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
                if (hover && !active) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setColor(Theme.PANEL2);
                    g2.fillRect(0, 0, getWidth(), getHeight());
                    g2.dispose();
                }
                super.paintComponent(g);
            }
        };
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(Theme.SANS_BOLD);
        Color fg = active ? Theme.TEXT : Theme.MUTED;
        b.setForeground(fg);
        Widgets.lockTextColor(b); // giữ chữ sáng khi nhấn/giữ
        b.setIcon(new NavIcon(kind, 15, active ? Theme.ACCENT : fg));
        b.setIconTextGap(7);
        b.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, active ? 3 : 0, 0, Theme.ACCENT),
                BorderFactory.createEmptyBorder(11, 16, active ? 8 : 11, 16)));
        b.addActionListener(a -> openCard(card));
        return b;
    }

    /** Chuyển sang một sub-tab (Tasks/Memory/Settings) + vẽ lại thanh tab cho đúng highlight. Dùng chung
     *  cho nút sub-tab và các nút điều hướng khác (vd "Configure in Settings" ở box chạm trần budget). */
    private void openCard(String card) {
        currentCard = card;
        openFinding = null;
        cards.show(cardHost, card);
        if ("Memory".equals(card)) {
            refreshMemory();
        }
        root.remove(subTabBar);
        subTabBar = subTabBar();
        root.add(subTabBar, BorderLayout.NORTH);
        root.revalidate();
        root.repaint();
    }

    // ---------------- Tasks card ----------------

    private static final int TASK_LIST_W = 344;
    private static final int TASK_RAIL_W = 38;

    private JComponent tasksCard() {
        taskSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                taskListCollapsed ? collapsedRail() : taskListPanel(), detailHost);
        taskSplit.setBorder(null);
        taskSplit.setBackground(Theme.BG);
        taskSplit.setContinuousLayout(true);
        taskSplit.setResizeWeight(0); // task list cố định, detail nở để nội dung không bị che
        taskSplit.setEnabled(false);  // Khoá kéo divider (dùng nút ‹/› để thu/mở) — tỉ lệ cố định
        taskSplit.setDividerSize(1);  // đường chia mảnh, không phải tay kéo
        detailHost.setBackground(Theme.BG);
        int loc = taskListCollapsed ? TASK_RAIL_W : TASK_LIST_W;
        taskSplit.setDividerLocation(loc);
        SwingUtilities.invokeLater(() -> taskSplit.setDividerLocation(loc)); // ghim sau khi realize
        return taskSplit;
    }

    /** Thu gọn / mở lại danh sách task (nút ‹ / › — bám design). */
    private void toggleTaskList() {
        taskListCollapsed = !taskListCollapsed;
        if (taskSplit == null) {
            return;
        }
        taskSplit.setLeftComponent(taskListCollapsed ? collapsedRail() : taskListPanel());
        int loc = taskListCollapsed ? TASK_RAIL_W : TASK_LIST_W;
        taskSplit.setDividerLocation(loc);
        SwingUtilities.invokeLater(() -> taskSplit.setDividerLocation(loc));
        if (!taskListCollapsed) {
            refreshTasks();
        }
        taskSplit.revalidate();
        taskSplit.repaint();
    }

    /** Dải hẹp khi thu gọn: nút › để mở lại + các dot trạng thái (cuộn được khi nhiều task). */
    private JComponent collapsedRail() {
        // Expand (›) + New task (+) ghim trên cùng (không cuộn mất); dots trạng thái cuộn ở dưới.
        JPanel controls = new JPanel();
        controls.setLayout(new BoxLayout(controls, BoxLayout.Y_AXIS));
        controls.setOpaque(false);
        controls.setBorder(Theme.pad(8, 0, 8, 0));
        JButton exp = chevron(NavIcon.Kind.EXPAND_RAIL, "Expand task list");
        exp.setAlignmentX(Component.CENTER_ALIGNMENT);
        controls.add(exp);
        controls.add(Box.createVerticalStrut(6));
        JButton add = Widgets.button("+", Widgets.Kind.ACCENT);
        add.setAlignmentX(Component.CENTER_ALIGNMENT);
        add.setToolTipText("New task");
        add.setMargin(new java.awt.Insets(4, 8, 4, 8));
        add.addActionListener(a -> {
            if (onNewTask != null) {
                onNewTask.run();
            }
        });
        controls.add(add);

        JPanel dots = new JPanel();
        dots.setLayout(new BoxLayout(dots, BoxLayout.Y_AXIS));
        dots.setOpaque(false);
        dots.setBorder(Theme.pad(12, 0, 8, 0));
        for (Task t : taskManager.list()) {
            JComponent d = railDot(t);
            d.setAlignmentX(Component.CENTER_ALIGNMENT);
            dots.add(d);
            dots.add(Box.createVerticalStrut(10));
        }
        // Nhiều task hơn chiều cao dải → cho cuộn (trước đây không bọc scroll nên không xem hết được).
        JScrollPane dotsScroll = new JScrollPane(scrollableTop(dots));
        dotsScroll.setBorder(null);
        dotsScroll.getViewport().setBackground(Theme.PANEL);
        dotsScroll.getVerticalScrollBar().setUnitIncrement(16);
        dotsScroll.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED);
        dotsScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(Theme.PANEL);
        p.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER));
        p.setPreferredSize(new Dimension(TASK_RAIL_W, 10));
        p.setMinimumSize(new Dimension(TASK_RAIL_W, 10));
        p.add(controls, BorderLayout.NORTH);
        p.add(dotsScroll, BorderLayout.CENTER);
        return p;
    }

    /** Màu dot trạng thái task ở rail (bám design: running amber, done green). */
    private static Color railDotColor(com.llm.injection.fuzzer.model.TaskState s) {
        // Dùng chung bảng màu với pill trạng thái (statusColor) để collapsed rail khớp detail:
        // Running/Queued = xanh dương, Paused = vàng, Completed = xanh lá, Failed = đỏ.
        return Theme.statusColor(s.name());
    }

    /** Dot tròn 1 task ở collapsed rail — click → chọn task + mở lại panel. */
    private JComponent railDot(Task t) {
        final Color c = railDotColor(t.state());
        JButton b = new JButton() {
            @Override
            protected void paintComponent(java.awt.Graphics g) {
                java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                        java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                boolean sel = t.id().equals(selectedTaskId);
                int d = 12;
                int x = (getWidth() - d) / 2;
                int y = (getHeight() - d) / 2;
                if (sel) {
                    g2.setColor(Widgets.mix(c, Theme.PANEL, 0.6));
                    g2.fillOval(x - 3, y - 3, d + 6, d + 6);
                }
                g2.setColor(c);
                g2.fillOval(x, y, d, d);
                g2.dispose();
            }
        };
        b.setPreferredSize(new Dimension(TASK_RAIL_W, 18));
        b.setMaximumSize(new Dimension(TASK_RAIL_W, 18));
        b.setAlignmentX(Component.CENTER_ALIGNMENT);
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setToolTipText(taskTitle(t) + " - " + statusWord(t.state().name()));
        b.addActionListener(a -> {
            selectedTaskId = t.id();
            selectedAttemptSeq = -1;
            openFinding = null;
            toggleTaskList(); // mở lại panel, hiện task vừa chọn
        });
        return b;
    }

    private JButton chevron(NavIcon.Kind kind, String tip) {
        JButton b = new JButton();
        b.setIcon(new NavIcon(kind, 16, Theme.MUTED));
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setToolTipText(tip);
        b.addActionListener(a -> toggleTaskList());
        return b;
    }

    private JComponent taskListPanel() {
        JPanel head = new JPanel(new BorderLayout(8, 0));
        head.setBackground(Theme.PANEL);
        head.setBorder(Theme.pad(10, 12, 8, 12));
        JLabel t = new JLabel("Tasks");
        t.setForeground(Theme.TEXT);
        t.setFont(Theme.H);
        JPanel titleWrap = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        titleWrap.setOpaque(false);
        titleWrap.add(chevron(NavIcon.Kind.COLLAPSE, "Collapse task list"));
        titleWrap.add(t);
        head.add(titleWrap, BorderLayout.WEST);
        JButton newTask = Widgets.button("+ New task", Widgets.Kind.ACCENT);
        newTask.addActionListener(a -> {
            if (onNewTask != null) {
                onNewTask.run();
            } else {
                Dialogs.message(root, "New task", "Right-click a request → Scan with LLM Injection Fuzzer.", Dialogs.Kind.INFO);
            }
        });
        // 2 nút cùng bên phải header: New task (trái) + Export all (phải). FlowLayout.RIGHT giữ thứ tự thêm.
        JButton exportAll = Widgets.button("Export all", Widgets.Kind.FLAT);
        exportAll.setToolTipText("Export one consolidated report for ALL tasks");
        exportAll.addActionListener(a -> exportAllTasks());
        JPanel headRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        headRight.setOpaque(false);
        headRight.add(newTask);   // trái
        headRight.add(exportAll); // phải
        head.add(headRight, BorderLayout.EAST);

        JPanel searchWrap = new JPanel(new BorderLayout());
        searchWrap.setBackground(Theme.PANEL);
        searchWrap.setBorder(Theme.pad(0, 12, 10, 12));
        taskSearch.setOpaque(false); // nền bo tròn do paintComponent vẽ (góc ngoài để lộ PANEL)
        taskSearch.setBackground(Theme.PANEL2);
        taskSearch.setForeground(Theme.TEXT);
        taskSearch.setFont(Theme.SANS);
        taskSearch.setCaretColor(Theme.TEXT);
        // Chỉ còn padding trong (viền bo tròn do paintBorder vẽ) — bỏ LineBorder vuông.
        taskSearch.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        taskSearch.setPreferredSize(new Dimension(taskSearch.getPreferredSize().width, 32));
        taskSearch.putClientProperty("JTextField.placeholderText", "Search");
        // Màu chữ placeholder mặc định của FlatLaf quá mờ trên nền tối → đặt màu đọc rõ (hợp cả dark/light).
        taskSearch.putClientProperty("FlatLaf.style", "placeholderForeground: #8C9199");
        searchWrap.add(taskSearch, BorderLayout.CENTER);

        taskListBody.setLayout(new BoxLayout(taskListBody, BoxLayout.Y_AXIS));
        taskListBody.setBackground(Theme.PANEL);
        taskListBody.setBorder(Theme.pad(8, 10, 10, 10));
        JScrollPane scroll = new JScrollPane(fillViewport(taskListBody));
        scroll.setBorder(null);
        scroll.getViewport().setBackground(Theme.PANEL);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(Theme.PANEL);
        panel.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER));
        panel.setPreferredSize(new Dimension(346, 10));
        panel.setMinimumSize(new Dimension(300, 10));
        JPanel top = new JPanel(new BorderLayout());
        top.setBackground(Theme.PANEL);
        top.add(head, BorderLayout.NORTH);
        top.add(searchWrap, BorderLayout.SOUTH);
        panel.add(top, BorderLayout.NORTH);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    /**
     * Chữ ký cấu trúc của task list: đổi ⇒ cần dựng lại list; giống ⇒ bỏ qua (counter/progress của task
     * đang chạy không nằm trong đây → event quét dồn dập không churn cả list, EDT nhẹ → chuyển task mượt).
     * Counter trong card được đồng hồ 1Hz làm tươi ({@link #tickClock}).
     */
    private String taskListSignature() {
        StringBuilder sb = new StringBuilder();
        sb.append(taskListCollapsed).append('|').append(selectedTaskId).append('|').append(text(taskSearch));
        for (Task t : taskManager.list()) {
            sb.append(';').append(t.id()).append(':').append(t.state()).append(':')
                    .append(t.findings().size());
        }
        return sb.toString();
    }

    private void refreshTasks() {
        lastRenderMs = System.currentTimeMillis(); // mốc giãn cách (click trực tiếp cũng tính)
        String sig = taskListSignature();
        if (!sig.equals(lastTaskListSig)) { // chỉ dựng lại list khi cấu trúc đổi (thêm/xoá/đổi trạng thái…)
            lastTaskListSig = sig;
            if (taskListCollapsed) {
                rebuildCollapsedRail(); // collapsed: dựng lại dải dot để dot trạng thái cập nhật (done→xanh lá)
            } else {
                rebuildTaskList();
            }
        }
        renderDetail();
    }

    /** Dựng lại dải thu gọn tại chỗ (giữ scroll) → dot trạng thái task đổi màu khi hoàn thành dù đang collapsed. */
    private void rebuildCollapsedRail() {
        if (taskSplit == null || !taskListCollapsed) {
            return;
        }
        taskSplit.setLeftComponent(collapsedRail());
        pinTaskSplit(); // setLeftComponent làm nhảy divider → ghim lại về TASK_RAIL_W
    }

    /** Dựng lại card counter trong list (đồng hồ 1Hz gọi) để "x/max req" vẫn nhảy ~1/giây mà không churn. */
    private void refreshTaskListCounters() {
        // 1Hz: nếu cấu trúc list không đổi (thêm/xoá/trạng thái/finding/chọn/search giống) → chỉ setText counter
        // "x/max req" tại chỗ, không rebuild (hết churn/chớp list mỗi giây). Cấu trúc đổi → rebuild đầy đủ.
        String sig = taskListSignature();
        if (!sig.equals(lastTaskListSig) || cardReqLabels.isEmpty()) {
            lastTaskListSig = sig;
            rebuildTaskList();
            return;
        }
        for (Task t : taskManager.list()) {
            JLabel lbl = cardReqLabels.get(t.id());
            TaskRuntime rt = runtimes.get(t.id());
            if (lbl == null || rt == null) {
                continue;
            }
            com.llm.injection.fuzzer.model.TaskState ts = t.state();
            boolean done = ts != com.llm.injection.fuzzer.model.TaskState.RUNNING
                    && ts != com.llm.injection.fuzzer.model.TaskState.PAUSED
                    && ts != com.llm.injection.fuzzer.model.TaskState.QUEUED;
            lbl.setText(done ? "done   " + rt.requests + " req"
                    : rt.requests + " / " + effMaxRequests(rt) + " req");
        }
    }

    private void rebuildTaskList() {
        taskListBody.removeAll();
        cardReqLabels.clear(); // card dựng lại → cache label req cũ vô hiệu, taskCard() sẽ nạp lại
        String q = text(taskSearch).toLowerCase(Locale.ROOT);
        List<Task> list = taskManager.list();
        boolean any = false;
        for (Task t : list) {
            if (!q.isEmpty() && !matchesTask(t, q)) {
                continue;
            }
            any = true;
            taskListBody.add(taskCard(t));
            taskListBody.add(Box.createVerticalStrut(8));
        }
        if (selectedTaskId == null && !list.isEmpty()) {
            selectedTaskId = list.get(0).id();
        }
        if (any) {
            // list ngắn hơn khung → glue đuôi đẩy khoảng trống xuống dưới, thẻ bám trên (như cũ); list dài
            // hơn khung → body cao hơn viewport, glue co về 0 và cuộn bình thường.
            taskListBody.add(Box.createVerticalGlue());
        } else {
            JPanel empty = new JPanel();
            empty.setLayout(new BoxLayout(empty, BoxLayout.Y_AXIS));
            empty.setOpaque(false);
            empty.setAlignmentX(Component.CENTER_ALIGNMENT);

            JLabel e1 = new JLabel("No tasks yet.");
            e1.setFont(Theme.SANS_BOLD);
            e1.setForeground(Theme.MUTED);
            e1.setAlignmentX(Component.CENTER_ALIGNMENT);

            JLabel e2 = new JLabel("Capture a request from Proxy");
            e2.setFont(Theme.SANS.deriveFont(12f));
            e2.setForeground(Theme.MUTED2);
            e2.setAlignmentX(Component.CENTER_ALIGNMENT);

            JLabel e3 = new JLabel("or Repeater to create a task.");
            e3.setFont(Theme.SANS.deriveFont(12f));
            e3.setForeground(Theme.MUTED2);
            e3.setAlignmentX(Component.CENTER_ALIGNMENT);

            empty.add(e1);
            empty.add(Box.createVerticalStrut(6));
            empty.add(e2);
            empty.add(Box.createVerticalStrut(2));
            empty.add(e3);

            // Căn giữa dọc (glue trên + dưới) → cân xứng với empty state panel phải, hết lệch-dính-trên.
            taskListBody.add(Box.createVerticalGlue());
            taskListBody.add(empty);
            taskListBody.add(Box.createVerticalGlue());
        }
        taskListBody.revalidate();
        taskListBody.repaint();
    }

    private JComponent taskCard(Task t) {
        TaskRuntime rt = runtimes.computeIfAbsent(t.id(), k -> new TaskRuntime());
        boolean sel = t.id().equals(selectedTaskId);
        Widgets.Card card = new Widgets.Card(8, sel ? Theme.SELECTION : Theme.PANEL,
                sel ? Theme.BORDER2 : Theme.BORDER);
        card.setLayout(new BorderLayout(0, 6));
        card.setBorder(Theme.pad(11, 12, 11, 12));
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 112));
        card.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel row1 = new JPanel(new BorderLayout(8, 0));
        row1.setOpaque(false);
        JComponent title = breadcrumb("SQLi", taskSubject(t), false, t.id());
        title.setToolTipText(t.prompt());
        JLabel src = small(t.source().isEmpty() ? t.target().host() : t.source(), Theme.MUTED2);
        src.setHorizontalAlignment(SwingConstants.RIGHT);
        row1.add(src, BorderLayout.EAST);
        row1.add(title, BorderLayout.CENTER);
        card.add(row1, BorderLayout.NORTH);

        // Giữa: prompt (dòng phụ, bám design "Prompt: …") + progress bar (Req x/max) khi đang chạy.
        JPanel mid = new JPanel();
        mid.setOpaque(false);
        mid.setLayout(new BoxLayout(mid, BoxLayout.Y_AXIS));
        JLabel prompt = small("Prompt: \"" + ellipsize(t.prompt(), 36) + "\"", Theme.MUTED);
        prompt.setToolTipText(t.prompt());
        prompt.setAlignmentX(Component.LEFT_ALIGNMENT);
        mid.add(prompt);
        com.llm.injection.fuzzer.model.TaskState ts = t.state();
        if (ts == com.llm.injection.fuzzer.model.TaskState.RUNNING) {
            // Đang chạy → thanh "chạy qua lại" (indeterminate) cho trực quan (số req ít không lộ ở bar xác định).
            com.llm.injection.fuzzer.ui.theme.MarqueeBar bar =
                    new com.llm.injection.fuzzer.ui.theme.MarqueeBar(Theme.statusColor("running"), 5);
            bar.setAlignmentX(Component.LEFT_ALIGNMENT);
            mid.add(Box.createVerticalStrut(5));
            mid.add(bar);
        } else if (ts == com.llm.injection.fuzzer.model.TaskState.PAUSED) {
            // Tạm dừng → thanh xác định (đóng băng) thể hiện tiến trình đã đi được.
            Widgets.Bar bar = new Widgets.Bar();
            bar.setAlignmentX(Component.LEFT_ALIGNMENT);
            bar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 5));
            bar.setPreferredSize(new Dimension(10, 5));
            int max = Math.max(1, effMaxRequests(rt));
            bar.set(rt.requests / (double) max, Theme.BLUE);
            mid.add(Box.createVerticalStrut(5));
            mid.add(bar);
        }
        card.add(mid, BorderLayout.CENTER);

        JPanel row3 = new JPanel(new BorderLayout());
        row3.setOpaque(false);
        String st = t.state().name();
        int nf = t.findings().size();
        JLabel left;
        if (nf > 0) {
            left = iconLabel(NavIcon.Kind.CHECK, Theme.GREEN, nf + " confirmed");
        } else {
            left = dotLabel(statusWord(st), Theme.statusColor(st));
            left.setFont(Theme.SANS);
        }
        row3.add(left, BorderLayout.WEST);
        boolean done = ts != com.llm.injection.fuzzer.model.TaskState.RUNNING
                && ts != com.llm.injection.fuzzer.model.TaskState.PAUSED
                && ts != com.llm.injection.fuzzer.model.TaskState.QUEUED;
        String right = done ? "done   " + rt.requests + " req"
                : rt.requests + " / " + effMaxRequests(rt) + " req";
        JLabel reqLabel = small(right, Theme.MUTED2);
        cardReqLabels.put(t.id(), reqLabel); // → refreshTaskListCounters() cập nhật tại chỗ, không rebuild
        row3.add(reqLabel, BorderLayout.EAST);
        card.add(row3, BorderLayout.SOUTH);

        MouseAdapter cardClick = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (!t.id().equals(selectedTaskId)) {
                    selectedAttemptSeq = -1; // đổi task → bỏ chọn row Logger cũ
                    taskJustSwitched = true; // → content về đầu, không giữ scroll task cũ
                    timelineWindowExtra = 0; // task mới → về window cơ bản
                }
                selectedTaskId = t.id();
                selectedRailKey = null;
                progressNotice = null;
                openFinding = null;
                refreshTasks();
            }
        };
        // Gắn click cho cả card + mọi con (title/prompt/req…): Swing giao event cho component sâu nhất, con
        // không có listener thì nuốt click → trước đây chỉ click vùng trống mới đổi task. Nay click đâu cũng đổi.
        addClickRecursive(card, cardClick);
        return card;
    }

    /** Gắn một MouseListener cho component và tất cả con cháu → click vào bất kỳ đâu trên card đều kích hoạt. */
    private static void addClickRecursive(Component c, MouseAdapter l) {
        c.addMouseListener(l);
        if (c instanceof java.awt.Container) {
            for (Component child : ((java.awt.Container) c).getComponents()) {
                addClickRecursive(child, l);
            }
        }
    }

    // ---------------- Task detail ----------------

    /**
     * Chữ ký cấu trúc của detail view: đổi ⇒ cần rebuild; giống ⇒ bỏ qua (chỉ counter đổi thì để đồng hồ
     * 1Hz lo). Không gồm token/req/time (counter) để event progress dồn dập không gây rebuild.
     */
    private String detailSignature(Task t) {
        if (t == null) {
            return "none";
        }
        return shellSignature(t) + "##" + timelineSignature(t);
    }

    /**
     * Chữ ký "khung" (header/tabs/status/footer/guidance): phần ít đổi (state, số finding ảnh hưởng nút
     * footer, tab Logger, mở finding, Task summary, chờ budget…). Đổi ⇒ dựng lại cả card. Không gồm
     * step/trace/attempt (những thứ đổi mỗi request) để event real-time chỉ thay CENTER, không đụng guidance.
     */
    private String shellSignature(Task t) {
        if (t == null) {
            return "none";
        }
        TaskRuntime rt = runtimes.get(t.id());
        boolean finishing = rt != null && rt.finishing;
        return t.id() + "|" + t.state() + "|fn" + t.findings().size() + "|lg" + showLogger
                + "|of" + (openFinding == null ? "" : System.identityHashCode(openFinding))
                + "|fin" + finishing + "|ap" + pendingApproval.containsKey(t.id())
                + "|sum" + taskSummaryExpanded + "|cl" + taskListCollapsed
                + "|aw" + (controls != null && controls.get(t.id()) != null
                        && controls.get(t.id()).isAwaitingBudget());
    }

    /** Chữ ký "dòng thời gian" (CENTER): step/trace/attempt + bước rail đang chọn + notice. Đổi ⇒ chỉ thay CENTER. */
    private String timelineSignature(Task t) {
        if (t == null) {
            return "none";
        }
        TaskRuntime rt = runtimes.get(t.id());
        int steps = rt == null ? 0 : rt.steps.size();
        int trace = rt == null ? 0 : rt.trace.size();
        int atts = rt == null ? 0 : rt.attempts.size();
        return "st" + steps + "|tr" + trace + "|at" + atts + "|rk" + selectedRailKey + "|pn" + progressNotice
                + "|we" + timelineWindowExtra; // "load earlier" đổi window → cần thay CENTER
    }

    /** Gỡ cache view + scroll + editor Burp của một task (khi Remove) — tránh giữ tài nguyên vô hạn. */
    private void evictTask(String taskId) {
        JComponent view = detailViewCache.remove(taskId);
        liveLabels.remove(taskId);
        cardReqLabels.remove(taskId);
        if (view != null) {
            detailHost.remove(view); // gỡ card khỏi CardLayout (tránh giữ editor Burp mãi)
        }
        detailViewSig.remove(taskId);
        cardShellSig.remove(taskId);
        cardTimelineSig.remove(taskId);
        taskContentScroll.remove(taskId);
        if (taskId.equals(shownDetailKey)) {
            shownDetailKey = "";
        }
        String prefix = taskId + ":";
        phaseReqEditors.keySet().removeIf(k -> k.startsWith(prefix));
        phaseRespEditors.keySet().removeIf(k -> k.startsWith(prefix));
    }

    /** Trỏ các field live (status/footer/summary tiles) về label của task {@code key} đang hiện. Switch bằng
     *  cl.show (không rebuild) → field đơn vẫn trỏ label task dựng sau cùng, đồng hồ 1Hz update nhầm. */
    private void applyLiveLabels(String key) {
        JLabel[] L = liveLabels.get(key);
        liveStatus = L != null ? L[0] : null;
        liveFooter = L != null ? L[1] : null;
        sumFindingsVal = L != null ? L[2] : null;
        sumReqVal = L != null ? L[3] : null;
        sumTokVal = L != null ? L[4] : null;
        sumTimeVal = L != null ? L[5] : null;
    }

    private void renderDetail() {
        // Mỗi task = 1 card trong CardLayout. Chuyển TASK = show() card (các card khác vẫn gắn, editor Burp
        // không bị gỡ/gắn lại) → tức thì, hết lag. Chỉ dựng lại card khi cấu trúc task đổi (sig khác); khi
        // chỉ counter đổi hoặc event task khác → không làm gì (đồng hồ 1Hz tự cập nhật nhãn).
        Task cur = selectedTask();
        String sig = detailSignature(cur);
        String key = cur == null ? "none" : cur.id();
        java.awt.CardLayout cl = (java.awt.CardLayout) detailHost.getLayout();

        // Đang hiện đúng card này + cấu trúc không đổi → giữ nguyên.
        if (key.equals(shownDetailKey) && sig.equals(lastDetailSig) && !taskJustSwitched) {
            return;
        }

        // Tách vùng: nếu chỉ phần dòng thời gian đổi (có request/step mới) còn "khung" (header/guidance/
        // footer) giữ nguyên → chỉ thay CENTER, không dựng lại cả card. Nhờ đó ô nhập guidance ở SOUTH không
        // bị đụng → giữ nguyên chữ đang gõ + con trỏ + focus (không cần hoãn rebuild hay giữ nháp).
        if (!taskJustSwitched && key.equals(shownDetailKey) && openFinding == null && !showLogger
                && cur != null && swapTimelineOnly(key, cur, sig)) {
            return;
        }

        JComponent cached = detailViewCache.get(key);
        boolean needBuild = cached == null || !sig.equals(detailViewSig.get(key));

        // Chuyển TASK tức thì ngay cả với task đang chạy: nếu đã có card (dù nội dung hơi cũ vì task chạy
        // vẫn đổi sig) → hiện ngay card đó, rồi làm tươi nội dung mới ở nhịp sau (throttled) — không dựng
        // lại đồng bộ lúc click nên không khựng. Chỉ task chưa từng mở mới phải dựng (lần đầu, không tránh).
        if (taskJustSwitched && cached != null) {
            taskJustSwitched = false;
            progressContentScroll = taskContentScroll.get(key);
            cl.show(detailHost, key);
            applyLiveLabels(key); // show card cũ → trỏ field live về label task này (nếu không: header/footer đóng băng)
            TaskRuntime rtNow = runtimes.get(key);
            if (rtNow != null) {
                updateLiveLabels(cur, rtNow); // Đẩy ngay số liệu hiện tại vào label (khỏi nháy text cũ → tick sau mới nhảy)
            }
            shownDetailKey = key;
            lastDetailSig = detailViewSig.get(key); // sig của card đang hiện (có thể cũ hơn sig hiện tại)
            if (needBuild) {
                scheduleRender(); // làm tươi nội dung task đang chạy ở nhịp sau, không chặn thao tác
            }
            pinTaskSplit();
            return;
        }

        // Tail-follow chỉ khi dựng lại cùng task đang xem (task đang chạy cập nhật); chuyển card → card tự
        // giữ scroll riêng (không rebuild nên không mất vị trí).
        boolean sameTaskRebuild = needBuild && key.equals(shownDetailKey) && !taskJustSwitched;
        if (sameTaskRebuild) {
            JScrollPane old = taskContentScroll.get(key);
            if (old != null) {
                javax.swing.JScrollBar vb = old.getVerticalScrollBar();
                savedContentScroll = vb.getValue();
                contentWasAtBottom = vb.getValue() + vb.getVisibleAmount() >= vb.getMaximum() - 24;
            }
        } else {
            savedContentScroll = 0;
            contentWasAtBottom = false;
        }

        if (needBuild) {
            if (cached != null) {
                detailHost.remove(cached); // bỏ card cũ cùng tên trước khi thêm card mới
            }
            liveStatus = null;
            liveFooter = null;
            sumFindingsVal = null;
            sumReqVal = null;
            sumTokVal = null;
            sumTimeVal = null;
            progressContentScroll = null;
            JComponent view;
            if (cur == null) {
                view = emptyDetail();
            } else if (openFinding != null) {
                view = findingDetailView(cur, openFinding);
            } else {
                view = taskDetailView(cur);
            }
            detailViewCache.put(key, view);
            liveLabels.put(key, new JLabel[] {liveStatus, liveFooter, sumFindingsVal, sumReqVal, sumTokVal, sumTimeVal});
            detailViewSig.put(key, sig);
            cardShellSig.put(key, shellSignature(cur));      // mốc khung của card vừa dựng (cho swap center sau)
            cardTimelineSig.put(key, timelineSignature(cur));
            detailHost.add(view, key); // card name = key (task id / "none")
        }
        cl.show(detailHost, key);
        applyLiveLabels(key); // needBuild→trỏ về label vừa dựng; !needBuild→trỏ về label cache (tránh field đơn trỏ task khác)
        shownDetailKey = key;
        lastDetailSig = sig;
        taskJustSwitched = false;
        if (needBuild) {
            // Lay out đồng bộ ngay (validate) rồi khôi phục vị trí cuộn trước khi vẽ khung đầu tiên → không
            // còn "nháy về đầu rồi nhảy lại" mỗi khi event real-time (request/step mới) dựng lại timeline.
            detailHost.validate();
            restoreContentScroll();
            detailHost.repaint();
        }
        pinTaskSplit();
    }

    /**
     * Khôi phục vị trí cuộn của progress content sau khi dựng lại: bám đáy (tail-follow) nếu lúc trước đang
     * ở đáy (xem live), else giữ đúng offset cũ. Gọi sau {@code validate()} để scrollbar đã có max đúng →
     * set đồng bộ, không nháy. {@link #progressContentScroll} null (finding/empty view) → bỏ qua.
     */
    private void restoreContentScroll() {
        if (progressContentScroll == null) {
            return;
        }
        javax.swing.JScrollBar vb = progressContentScroll.getVerticalScrollBar();
        vb.setValue(contentWasAtBottom ? vb.getMaximum() : Math.min(savedContentScroll, vb.getMaximum()));
    }

    /**
     * Tách vùng hiển thị: khi khung (header/guidance/footer) không đổi mà chỉ dòng thời gian đổi (request/
     * step mới), thay duy nhất thành phần CENTER của card đang hiện thay vì dựng lại cả card. Nhờ đó ô nhập
     * guidance ở SOUTH không bị re-parent → giữ nguyên chữ + con trỏ + focus. Trả {@code false} nếu không
     * swap được (khung đổi / card chưa dựng / không phải view progress) → caller dựng lại đầy đủ.
     */
    private boolean swapTimelineOnly(String key, Task cur, String fullSig) {
        JComponent cardC = detailViewCache.get(key);
        if (!(cardC instanceof JPanel) || !(cardC.getLayout() instanceof java.awt.BorderLayout)) {
            return false;
        }
        // Khung phải giữ nguyên so với card đang cache; khung đổi (state/finding/tab…) → cần dựng lại cả card.
        if (!shellSignature(cur).equals(cardShellSig.get(key))) {
            return false;
        }
        JPanel card = (JPanel) cardC;
        java.awt.BorderLayout bl = (java.awt.BorderLayout) card.getLayout();
        java.awt.Component center = bl.getLayoutComponent(java.awt.BorderLayout.CENTER);
        if (center == null) {
            return false;
        }
        TaskRuntime rt = runtimes.computeIfAbsent(cur.id(), k -> new TaskRuntime());
        // Giữ vị trí cuộn của timeline cũ để khôi phục sau khi thay (bám đáy nếu đang xem live).
        JScrollPane old = taskContentScroll.get(key);
        if (old != null) {
            javax.swing.JScrollBar vb = old.getVerticalScrollBar();
            savedContentScroll = vb.getValue();
            contentWasAtBottom = vb.getValue() + vb.getVisibleAmount() >= vb.getMaximum() - 24;
        } else {
            savedContentScroll = 0;
            contentWasAtBottom = false;
        }
        progressContentScroll = null;
        JComponent newBody = progressBody(cur, rt); // chỉ dựng lại dòng thời gian (rail + content)
        card.remove(center);
        card.add(newBody, java.awt.BorderLayout.CENTER);
        cardTimelineSig.put(key, timelineSignature(cur));
        detailViewSig.put(key, fullSig);
        lastDetailSig = fullSig;
        card.validate();
        restoreContentScroll(); // khôi phục cuộn đồng bộ (không nháy)
        card.repaint();
        pinTaskSplit();
        return true;
    }

    /** Ghim divider sau mỗi lần rebuild detail — JSplitPane hay nhảy khi content đổi (xong scan). */
    private void pinTaskSplit() {
        if (taskSplit == null) {
            return;
        }
        int loc = taskListCollapsed ? TASK_RAIL_W : TASK_LIST_W;
        taskSplit.setDividerLocation(loc);
        SwingUtilities.invokeLater(() -> {
            if (taskSplit != null) {
                taskSplit.setDividerLocation(taskListCollapsed ? TASK_RAIL_W : TASK_LIST_W);
            }
        });
    }

    private JComponent emptyDetail() {
        JPanel p = new JPanel(new java.awt.GridBagLayout());
        p.setBackground(Theme.BG);
        JPanel box = new JPanel();
        box.setLayout(new BoxLayout(box, BoxLayout.Y_AXIS));
        box.setOpaque(false);

        // Star tile bo góc 56×56 (bám prototype design Empty).
        Widgets.Card tile = new Widgets.Card(14, Theme.PANEL, Theme.BORDER);
        tile.setLayout(new java.awt.GridBagLayout());
        tile.setPreferredSize(new Dimension(56, 56));
        tile.setMaximumSize(new Dimension(56, 56));
        tile.setMinimumSize(new Dimension(56, 56));
        tile.setAlignmentX(Component.CENTER_ALIGNMENT);
        JLabel star = new JLabel();
        star.setIcon(new NavIcon(NavIcon.Kind.STAR, 26, Theme.ACCENT));
        tile.add(star);
        box.add(tile);
        box.add(Box.createVerticalStrut(14));

        JLabel h = new JLabel("No tasks yet");
        h.setForeground(Theme.TEXT);
        h.setFont(Theme.H);
        h.setAlignmentX(Component.CENTER_ALIGNMENT);
        box.add(h);
        box.add(Box.createVerticalStrut(6));

        JLabel hint1 = new JLabel("Send a request from Proxy history or Repeater to LLM Injection Fuzzer,");
        hint1.setForeground(Theme.MUTED);
        hint1.setFont(Theme.SANS);
        hint1.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel hint2 = new JLabel("enter a prompt, and let the agent scan for SQLi.");
        hint2.setForeground(Theme.MUTED);
        hint2.setFont(Theme.SANS);
        hint2.setAlignmentX(Component.CENTER_ALIGNMENT);

        box.add(hint1);
        box.add(Box.createVerticalStrut(3));
        box.add(hint2);
        box.add(Box.createVerticalStrut(18));

        JButton newTask = Widgets.button("+ New task", Widgets.Kind.ACCENT);
        newTask.setAlignmentX(Component.CENTER_ALIGNMENT);
        newTask.setPreferredSize(new Dimension(126, 32));
        newTask.addActionListener(a -> {
            if (onNewTask != null) {
                onNewTask.run();
            } else {
                Dialogs.message(root, "New task", "Right-click a request → Scan with LLM Injection Fuzzer.", Dialogs.Kind.INFO);
            }
        });
        box.add(newTask);
        box.add(Box.createVerticalStrut(10));

        JButton guide = new JButton("View guide");
        guide.setFocusPainted(false);
        guide.setContentAreaFilled(false);
        guide.setOpaque(false); // tránh hộp nền vuông tối ở FlatLaf (Burp)
        guide.setBorderPainted(false);
        guide.setForeground(Theme.ACCENT);
        Widgets.lockTextColor(guide); // "View guide" — giữ chữ sáng khi nhấn/giữ
        guide.setFont(Theme.SANS);
        guide.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        guide.setAlignmentX(Component.CENTER_ALIGNMENT);
        guide.addActionListener(a -> Dialogs.guide(
                root, "Quick guide", List.of(
                        "Settings → configure the LLM provider (Base URL + Model) → Save.",
                        "In Proxy/Repeater, right-click a request → \"Scan with LLM Injection Fuzzer\".",
                        "Pick parameters + a prompt → Start. Follow progress under Task progress / Logger.")));
        box.add(guide);

        p.add(box);
        return p;
    }

    private JComponent taskDetailView(Task t) {
        TaskRuntime rt = runtimes.computeIfAbsent(t.id(), k -> new TaskRuntime());

        // Header.
        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(Theme.PANEL);
        header.setBorder(Theme.pad(12, 16, 10, 16));
        JPanel hl = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        hl.setOpaque(false);
        JLabel star = new JLabel();
        star.setIcon(new NavIcon(NavIcon.Kind.STAR, 16, Theme.ACCENT));
        JComponent title = breadcrumb("SQLi", taskSubject(t), true, t.id());
        title.setToolTipText(t.prompt());
        hl.add(star);
        hl.add(title);
        hl.add(Widgets.pillFilled(t.state().name().toLowerCase(Locale.ROOT), Theme.statusColor(t.state().name())));
        // Badge chế độ chạy: hiện "Interactive" khi task bật duyệt-từng-bước (bật ở New-task dialog) → người
        // dùng biết chế độ đang hiệu lực (sẽ có banner Approve/Edit/Skip trước mỗi payload).
        boolean interactive = controls != null && controls.get(t.id()) != null
                && controls.get(t.id()).isInteractive();
        if (interactive) {
            JComponent modePill = Widgets.pill("interactive", Theme.BLUE);
            modePill.setToolTipText("Step through each payload: the agent asks Approve/Edit/Skip before sending");
            hl.add(modePill);
        }
        header.add(hl, BorderLayout.WEST);
        if (t.state() == com.llm.injection.fuzzer.model.TaskState.RUNNING) {
            JButton pauseHdr = Widgets.iconButton(new NavIcon(NavIcon.Kind.PAUSE, 14, Theme.TEXT), Widgets.Kind.FLAT);
            pauseHdr.setToolTipText("Pause task");
            pauseHdr.addActionListener(a -> {
                if (controls != null) {
                    controls.pause(t.id());
                }
                publishState(t, com.llm.injection.fuzzer.model.TaskState.PAUSED, "paused by user");
            });
            header.add(pauseHdr, BorderLayout.EAST);
        } else if (t.state() == com.llm.injection.fuzzer.model.TaskState.PAUSED) {
            // Khi PAUSED: nút header đổi thành Resume (▶) thay vì ẩn hẳn (trước đây "nút biến mất" khi pause).
            JButton resumeHdr = Widgets.iconButton(new NavIcon(NavIcon.Kind.PLAY, 14, Theme.TEXT), Widgets.Kind.FLAT);
            resumeHdr.setToolTipText("Resume task");
            resumeHdr.addActionListener(a -> {
                if (controls != null) {
                    controls.resume(t.id());
                }
                publishState(t, com.llm.injection.fuzzer.model.TaskState.RUNNING, "resumed");
            });
            header.add(resumeHdr, BorderLayout.EAST);
        }

        // Sub-tabs + status line.
        JPanel subRow = new JPanel(new BorderLayout());
        subRow.setBackground(Theme.PANEL);
        subRow.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));
        JPanel subTabs = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        subTabs.setOpaque(false);
        subTabs.add(detailTab("Task progress", !showLogger));
        subTabs.add(detailTab("Logger", showLogger));
        subRow.add(subTabs, BorderLayout.WEST);

        JPanel statusLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        statusLeft.setOpaque(false);
        statusLeft.setBorder(Theme.pad(0, 8, 0, 0));
        statusLeft.add(Widgets.pillFilled(statusWord(t.state().name()), Theme.statusColor(t.state().name())));
        JLabel status = small(statusLineText(t, rt), Theme.MUTED);
        liveStatus = status; // đồng hồ real-time cập nhật text này mỗi giây khi RUNNING
        statusLeft.add(status);
        // Dải "Task summary" thu gọn (bám design): toggle + chevron vẽ tay (Burp không render ⌄).
        JButton sumToggle = new JButton("Task summary");
        sumToggle.setIcon(new NavIcon(
                taskSummaryExpanded ? NavIcon.Kind.CHEVRON_UP : NavIcon.Kind.CHEVRON_DOWN, 14, Theme.MUTED));
        sumToggle.setHorizontalTextPosition(SwingConstants.LEFT);
        sumToggle.setIconTextGap(6);
        sumToggle.setFocusPainted(false);
        sumToggle.setContentAreaFilled(false);
        sumToggle.setOpaque(false); // tránh hộp nền vuông tối ở FlatLaf (Burp)
        sumToggle.setBorderPainted(false);
        sumToggle.setForeground(Theme.MUTED);
        Widgets.lockTextColor(sumToggle); // "Task summary" — giữ chữ sáng khi nhấn/giữ
        sumToggle.setFont(Theme.SANS);
        sumToggle.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        sumToggle.setBorder(Theme.pad(0, 8, 0, 16));
        sumToggle.addActionListener(a -> {
            taskSummaryExpanded = !taskSummaryExpanded;
            renderDetail();
        });
        JPanel statusBar = new JPanel(new BorderLayout());
        statusBar.setOpaque(false);
        statusBar.add(statusLeft, BorderLayout.WEST);
        statusBar.add(sumToggle, BorderLayout.EAST);

        JPanel north = new JPanel(new BorderLayout());
        north.setBackground(Theme.PANEL);
        north.add(header, BorderLayout.NORTH);
        north.add(subRow, BorderLayout.CENTER);
        JPanel statusWrap = new JPanel(new BorderLayout());
        statusWrap.setBackground(Theme.PANEL);
        statusWrap.setBorder(Theme.pad(8, 0, 8, 0));
        statusWrap.add(statusBar, BorderLayout.NORTH);
        if (taskSummaryExpanded) {
            JComponent sumPanel = summarySection(t, rt);
            sumPanel.setBorder(Theme.pad(8, 16, 6, 16));
            statusWrap.add(sumPanel, BorderLayout.CENTER);
        }
        north.add(statusWrap, BorderLayout.SOUTH);

        JComponent body = showLogger ? loggerBody() : progressBody(t, rt);

        // Footer counters.
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(Theme.PANEL);
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Theme.pad(8, 16, 8, 16)));
        JPanel fl = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        fl.setOpaque(false);
        com.llm.injection.fuzzer.model.TaskState st = t.state();
        boolean runningOrPaused = st == com.llm.injection.fuzzer.model.TaskState.RUNNING
                || st == com.llm.injection.fuzzer.model.TaskState.PAUSED;
        if (!runningOrPaused) {
            // 1 nhãn cố định: báo cáo task luôn gồm tất cả finding + kết luận (kể cả 0 lỗ hổng).
            JButton export = Widgets.button("Export report", Widgets.Kind.ACCENT);
            export.setToolTipText("Export this task's report (all findings + conclusion)");
            export.addActionListener(a -> exportFindings(t));
            fl.add(export);
        }
        if (st == com.llm.injection.fuzzer.model.TaskState.PAUSED) {
            JButton resume = Widgets.button("Resume", Widgets.Kind.ACCENT);
            resume.setIcon(new NavIcon(NavIcon.Kind.PLAY, 14, Widgets.bestOn(Theme.ACCENT)));
            resume.addActionListener(a -> {
                if (controls != null) {
                    controls.resume(t.id());
                }
                publishState(t, com.llm.injection.fuzzer.model.TaskState.RUNNING, "resumed");
            });
            fl.add(resume);
        } else if (st == com.llm.injection.fuzzer.model.TaskState.RUNNING) {
            JButton pause = Widgets.button("Pause task", Widgets.Kind.FLAT);
            pause.setIcon(new NavIcon(NavIcon.Kind.PAUSE, 14, Theme.TEXT));
            pause.addActionListener(a -> {
                if (controls != null) {
                    controls.pause(t.id());
                }
                publishState(t, com.llm.injection.fuzzer.model.TaskState.PAUSED, "paused by user");
            });
            fl.add(pause);
        }
        if (st == com.llm.injection.fuzzer.model.TaskState.RUNNING
                || st == com.llm.injection.fuzzer.model.TaskState.PAUSED) {
            if (rt.finishing) {
                JButton finishing = Widgets.button("Finishing...", Widgets.Kind.FLAT);
                finishing.setEnabled(false);
                fl.add(finishing);
            } else {
                JButton finish = Widgets.button("Finish task", Widgets.Kind.FLAT);
                finish.addActionListener(a -> doFinishTask(t));
                fl.add(finish);
            }
        } else {
            // Done: tách bạch 2 cơ chế re-run — "Re-run task" chạy lại chính task này (tại chỗ),
            // "Re-run as new task" tạo task mới và giữ task này làm lịch sử.
            JButton rerun = Widgets.button("Re-run task", Widgets.Kind.FLAT);
            rerun.setToolTipText("Re-run this same task (no new task created)");
            rerun.addActionListener(a -> doRerunInPlace(t, 0));
            fl.add(rerun);
            JButton rerunNew = Widgets.button("Re-run as new task", Widgets.Kind.FLAT);
            rerunNew.setToolTipText("Create a new task from the original request/param, keeping this one as history");
            rerunNew.addActionListener(a -> doRerun(t, 0));
            fl.add(rerunNew);
            JButton remove = Widgets.button("Remove", Widgets.Kind.FLAT);
            remove.addActionListener(a -> {
                evictTask(t.id()); // gỡ cache view + editor Burp của task bị xóa (tránh phình)
                taskManager.remove(t.id());
                selectedTaskId = null;
                shownDetailKey = "";
                lastDetailSig = "";
                refreshTasks();
            });
            fl.add(remove);
        }
        footer.add(fl, BorderLayout.WEST);
        JLabel counters = new JLabel(footerText(t, rt));
        counters.setForeground(Theme.MUTED);
        liveFooter = counters; // đồng hồ real-time cập nhật text này mỗi giây khi RUNNING
        footer.add(counters, BorderLayout.EAST);

        JPanel south = new JPanel(new BorderLayout());
        south.setBackground(Theme.PANEL);
        // Nhập guidance khi đang chạy hoặc tạm dừng (pause → chỉ dẫn → resume là luồng tự nhiên).
        if (t.state() == com.llm.injection.fuzzer.model.TaskState.RUNNING
                || t.state() == com.llm.injection.fuzzer.model.TaskState.PAUSED) {
            JPanel gr = new JPanel(new BorderLayout(6, 0));
            gr.setBackground(Theme.PANEL);
            gr.setBorder(Theme.pad(8, 16, 0, 16));
            JTextField guide = new JTextField();
            field(guide);
            guide.putClientProperty("JTextField.placeholderText", "Add guidance while it runs...");
            guide.putClientProperty("FlatLaf.style", "placeholderForeground: #8C9199");
            // Ô nhập đổi viền sang ACCENT khi hover/focus (lúc định gõ) → rõ là đang nhập được; rời đi → viền thường.
            javax.swing.border.Border guideIdle = BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Theme.BORDER2), Theme.pad(4, 6, 4, 6));
            javax.swing.border.Border guideHot = BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Theme.ACCENT), Theme.pad(4, 6, 4, 6));
            guide.addFocusListener(new java.awt.event.FocusAdapter() {
                @Override
                public void focusGained(java.awt.event.FocusEvent e) {
                    guide.setBorder(guideHot);
                }

                @Override
                public void focusLost(java.awt.event.FocusEvent e) {
                    guide.setBorder(guideIdle);
                }
            });
            guide.addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    if (!guide.isFocusOwner()) {
                        guide.setBorder(guideHot);
                    }
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (!guide.isFocusOwner()) {
                        guide.setBorder(guideIdle);
                    }
                }
            });
            JButton send = Widgets.iconButton(new NavIcon(NavIcon.Kind.SEND, 14, Theme.TEXT), Widgets.Kind.FLAT);
            send.setToolTipText("Send guidance");
            Runnable doSend = () -> {
                String g = guide.getText().trim();
                if (!g.isEmpty() && controls != null && controls.get(t.id()) != null) {
                    controls.get(t.id()).addGuidance(g);
                    guide.setText("");
                    progressNotice = "Guidance sent - the agent applies it at the next step "
                            + "(shown in the timeline as \"Your guidance\").";
                    renderDetail(); // phản hồi ngay (khối "Your guidance" hiện khi controller nhận ở lượt kế)
                }
            };
            send.addActionListener(a -> doSend.run());
            guide.addActionListener(a -> doSend.run());
            // Trạng thái "gửi được / không" thể hiện rõ (Burp không render custom cursor): ô trống → icon xám mờ +
            // con trỏ mũi tên + tooltip "Type guidance first"; gõ có chữ → icon màu ACCENT (nổi) + con trỏ bàn tay.
            javax.swing.Icon sendIdle = new NavIcon(NavIcon.Kind.SEND, 14, Theme.MUTED2);
            javax.swing.Icon sendReady = new NavIcon(NavIcon.Kind.SEND, 14, Theme.ACCENT);
            Runnable updateSend = () -> {
                boolean empty = guide.getText().trim().isEmpty();
                send.setIcon(empty ? sendIdle : sendReady);
                send.setCursor(Cursor.getPredefinedCursor(
                        empty ? Cursor.DEFAULT_CURSOR : Cursor.HAND_CURSOR));
                send.setToolTipText(empty ? "Type guidance first" : "Send guidance");
            };
            updateSend.run();
            guide.getDocument().addDocumentListener(simple(updateSend));
            JLabel prefix = new JLabel(">");
            prefix.setForeground(Theme.ACCENT);
            prefix.setFont(Theme.MONO);
            gr.add(prefix, BorderLayout.WEST);
            gr.add(guide, BorderLayout.CENTER);
            gr.add(send, BorderLayout.EAST);

            // Chỉ dẫn đang hiệu lực (tích luỹ) + nút Clear để gỡ.
            String active = controls != null && controls.get(t.id()) != null
                    ? controls.get(t.id()).standingGuidance() : "";
            JPanel northWrap = new JPanel();
            northWrap.setOpaque(false);
            northWrap.setLayout(new BoxLayout(northWrap, BoxLayout.Y_AXIS));
            if (!active.isEmpty()) {
                JPanel ag = new JPanel(new BorderLayout(6, 0));
                ag.setBackground(Theme.PANEL);
                ag.setBorder(Theme.pad(8, 16, 0, 16));
                JLabel lbl = new JLabel("Active guidance: " + ellipsize(active, 90));
                lbl.setForeground(Theme.ACCENT);
                lbl.setFont(Theme.SANS);
                lbl.setToolTipText(active);
                lbl.setIcon(new NavIcon(NavIcon.Kind.SEND, 12, Theme.ACCENT));
                lbl.setIconTextGap(6);
                JButton clear = Widgets.button("Clear", Widgets.Kind.FLAT);
                clear.setToolTipText("Remove all standing guidance");
                clear.addActionListener(a -> {
                    if (controls != null && controls.get(t.id()) != null) {
                        controls.get(t.id()).clearGuidance();
                        progressNotice = "Guidance cleared.";
                        renderDetail();
                    }
                });
                ag.add(lbl, BorderLayout.CENTER);
                ag.add(clear, BorderLayout.EAST);
                northWrap.add(ag);
            }
            northWrap.add(gr);
            south.add(northWrap, BorderLayout.NORTH);
        }
        south.add(footer, BorderLayout.SOUTH);

        JPanel view = new JPanel(new BorderLayout());
        view.setBackground(Theme.PANEL);
        view.add(north, BorderLayout.NORTH);
        view.add(body, BorderLayout.CENTER);
        view.add(south, BorderLayout.SOUTH);
        return view;
    }

    private JComponent detailTab(String name, boolean active) {
        JButton b = new JButton(name);
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(Theme.SANS_BOLD);
        b.setForeground(active ? Theme.TEXT : Theme.MUTED);
        Widgets.lockTextColor(b); // giữ chữ sáng khi nhấn/giữ (FlatLaf không đổi sang pressedForeground tối)
        b.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, active ? 2 : 0, 0, Theme.ACCENT),
                BorderFactory.createEmptyBorder(8, 14, active ? 6 : 8, 14)));
        b.addActionListener(a -> {
            showLogger = "Logger".equals(name);
            renderDetail();
        });
        return b;
    }

    /** Task progress: step-rail (trái) + trace/findings (phải). */
    /** Bề rộng đọc tối đa của cột nội dung task-progress — tránh dòng chữ quá dài khi phóng to Burp. */
    private static final int MAX_CONTENT_WIDTH = 1040;
    /** Virtualization (windowing): view tổng chỉ dựng tối đa N mục timeline cuối (giống chat chỉ render tin gần
     *  đây) → chi phí dựng BOUNDED bất kể run dài; mục cũ hơn xem qua rail trái (segment từng bước đã nhỏ). */
    static final int TIMELINE_WINDOW = 120;

    /** Số mục timeline sẽ dựng ở view tổng sau windowing: start hiệu lực (≥ segStart) để chỉ giữ {@code window}
     *  mục cuối. {@code window} = WINDOW cơ bản + phần user đã "load earlier" (timelineWindowExtra). */
    static int windowStart(int segStart, int segEnd, boolean fullView, int window) {
        int start = Math.max(0, segStart);
        if (fullView && window > 0 && segEnd - start > window) {
            return segEnd - window;
        }
        return start;
    }

    private JComponent progressBody(Task t, TaskRuntime rt) {
        // Step rail.
        JPanel rail = new JPanel();
        rail.setLayout(new BoxLayout(rail, BoxLayout.Y_AXIS));
        rail.setBackground(Theme.PANEL);
        rail.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER), Theme.pad(10, 12, 10, 12)));
        JPanel legend = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        legend.setOpaque(false);
        legend.add(dotLabel("LLM", Theme.BLUE));
        legend.add(dotLabel("Oracle", Theme.GREEN));
        legend.add(dotLabel("Auto", Theme.MUTED2));
        legend.setAlignmentX(Component.LEFT_ALIGNMENT);
        rail.add(legend);
        rail.add(Box.createVerticalStrut(8));
        // Rail sinh dần: Prompt luôn đầu, rồi mỗi bước thực tế (rt.steps, có lặp) mọc dần với tên AI đặt.
        // Bước cuối = đang chạy (◉) khi task RUNNING; các bước trước = xong (✓). Click 1 bước → lọc nội dung.
        boolean running = t.state() == com.llm.injection.fuzzer.model.TaskState.RUNNING;
        boolean anySteps = !rt.steps.isEmpty();
        String sel = selectedRailKey;
        // highlight (nền sáng) = "đang xem bước nào": chưa chọn → bước đang chạy; đã click → bước được chọn.
        boolean promptActive = !anySteps && running;
        rail.add(railStep("PROMPT", "PROMPT", "Prompt", promptActive, anySteps || !running,
                sel == null ? promptActive : "PROMPT".equals(sel), true));
        for (int i = 0; i < rt.steps.size(); i++) {
            String[] s = rt.steps.get(i);
            String stepKey = "STEP:" + i; // Khoá duy nhất từng bước (không dùng tên pha chung) → lọc đúng 1 bước
            boolean isLast = i == rt.steps.size() - 1;
            boolean active = isLast && running; // bước cuối đang thực thi hành động của nó
            boolean highlight = sel == null ? active : stepKey.equals(sel); // click chọn → sáng đúng bước đó
            rail.add(railStep(stepKey, s[0], s[1], active, !active, highlight, true));
        }
        if (running) {
            rail.add(generatingRow()); // đang hình thành bước kế tiếp
        }
        JScrollPane railScroll = new JScrollPane(scrollableTop(rail));
        railScroll.setBorder(null);
        railScroll.getViewport().setBackground(Theme.PANEL);
        railScroll.setPreferredSize(new Dimension(252, 10));
        railScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        // Trace + findings: lọc theo bước rail đang chọn (null = hiện tất cả).
        // HOST bám bề rộng viewport (phủ full + nền + padding); cột đọc bên trong cap ở MAX_CONTENT_WIDTH,
        // căn trái → màn rộng/zoom thì dòng chữ không quá dài (dễ đọc, cân đối), màn hẹp vẫn phủ full khung.
        JPanel host = scrollableColumn();
        host.setBackground(Theme.PANEL);
        host.setBorder(Theme.pad(12, 16, 12, 16));
        JPanel content = new JPanel();
        content.setOpaque(false);
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setAlignmentX(Component.LEFT_ALIGNMENT);
        content.setMaximumSize(new Dimension(MAX_CONTENT_WIDTH, Integer.MAX_VALUE));
        if (rt.finishing && t.state() == com.llm.injection.fuzzer.model.TaskState.RUNNING) {
            content.add(noticeBar("Finishing - stopping now; exporting a report for what has been scanned.", Theme.AMBER));
            content.add(Box.createVerticalStrut(10));
        }
        com.llm.injection.fuzzer.model.TaskState ts = t.state();
        boolean done = ts != com.llm.injection.fuzzer.model.TaskState.RUNNING
                && ts != com.llm.injection.fuzzer.model.TaskState.PAUSED
                && ts != com.llm.injection.fuzzer.model.TaskState.QUEUED;
        // Lọc theo bước (không phải theo pha/cụm): null = hiện tất cả; "PROMPT" = chỉ prompt; "STEP:i" = chỉ
        // dòng-thời-gian của đúng bước i (các suy nghĩ + request thuộc bước đó). Nhờ đó click một suy nghĩ chỉ
        // hiện phần của nó, thay vì cả cụm nhiều request như trước.
        String filter = selectedRailKey;
        int selStep = stepIndexOf(filter);
        String selStepPhase = (selStep >= 0 && selStep < rt.steps.size()) ? rt.steps.get(selStep)[0] : null;
        int[] seg = stepSegment(rt.stepStarts, rt.timeline.size(), selStep);
        int segStart = seg[0];
        int segEnd = seg[1];
        boolean showPrompt = filter == null || "PROMPT".equals(filter);
        boolean showTimeline = filter == null || selStep >= 0; // chọn bước → hiện segment timeline của nó
        boolean showDone = done; // luôn hiện trạng thái cuối (kể cả card lỗi đỏ) bất kể filter đang chọn
        // Findings chỉ hiện ở view tổng (không lọc) hoặc bước REPORT. Không hiện dưới mọi bước CONFIRM: trước đây
        // chọn một bước confirm bất kỳ (kể cả "Verify time delay" không tạo ra finding đó) vẫn hiện tất cả findings
        // → sai ngữ cảnh. Chọn 1 bước = xem đúng req/resp của bước đó; finding thuộc về tổng kết.
        // Kết quả tổng (findings dương hoặc "No SQL injection found" âm) chỉ hiện ở view tổng (filter==null) hoặc
        // bước REPORT — không dính vào từng bước (chọn 1 step confirm/probe không nên kèm "no finding" tổng kết).
        boolean resultView = filter == null || "REPORT".equals(selStepPhase);
        boolean showFindings = !t.findings().isEmpty() && resultView;
        int added = 0;
        if (showPrompt) {
            content.add(block("Prompt", Theme.MUTED2, null, "\"" + t.prompt() + "\""));
            content.add(Box.createVerticalStrut(10));
            added++;
        }
        // Dòng thời gian: suy nghĩ (trace) + request/response (attempt) theo đúng thứ tự xảy ra. Mỗi cụm
        // request liên tiếp của một bước → 1 bảng Results ngay dưới suy nghĩ sinh ra nó ("nghĩ → hành động").
        if (rt.timeline.isEmpty()) {
            if (filter == null) {
                content.add(small("Waiting for the agent...", Theme.MUTED));
                added++;
            }
        } else if (showTimeline) {
            int end = Math.min(rt.timeline.size(), segEnd);
            // #2 Virtualization (windowing): view tổng (filter==null) chỉ dựng WINDOW mục cuối → bounded cost;
            // mục cũ hơn ẩn + notice "load earlier" (click mở thêm 1 khối). (Lọc 1 bước thì segment đã nhỏ.)
            int window = TIMELINE_WINDOW + Math.max(0, timelineWindowExtra);
            int i = windowStart(segStart, end, filter == null, window);
            if (i > Math.max(0, segStart)) {
                content.add(timelineHiddenNotice(i - Math.max(0, segStart)));
                content.add(Box.createVerticalStrut(8));
                added++;
            }
            while (i < end) {
                Object item = rt.timeline.get(i);
                if (item instanceof com.llm.injection.fuzzer.model.Attempt) {
                    int start = i;
                    List<com.llm.injection.fuzzer.model.Attempt> run = new ArrayList<>();
                    while (i < end && rt.timeline.get(i) instanceof com.llm.injection.fuzzer.model.Attempt) {
                        run.add((com.llm.injection.fuzzer.model.Attempt) rt.timeline.get(i));
                        i++;
                    }
                    if (!run.isEmpty()) {
                        // key editor theo vị trí cụm (ổn định qua rebuild vì timeline append-only).
                        String key = (selectedTaskId == null ? "none" : selectedTaskId) + ":TL" + start;
                        content.add(resultsSection(run, key));
                        content.add(Box.createVerticalStrut(10));
                        added++;
                    }
                } else {
                    String[] line = (String[]) item;
                    content.add(traceBlock(line[0], line[1]));
                    content.add(Box.createVerticalStrut(6));
                    added++;
                    i++;
                }
            }
        }
        if (showDone) {
            // Card lỗi (đỏ) luôn hiện bất kể view (fix ui-stopreason); card "No SQL injection found" chỉ ở
            // resultView (full/REPORT) — không dính vào từng step. doneStateBox tự phân biệt qua tham số này.
            JComponent doneBox = doneStateBox(t, rt, resultView);
            if (doneBox != null) {
                content.add(Box.createVerticalStrut(12));
                content.add(doneBox);
                added++;
            }
        }
        if (showFindings) {
            content.add(Box.createVerticalStrut(10));
            content.add(findingsHeader(t.findings()));
            content.add(Box.createVerticalStrut(4));
            for (Finding f : orderedFindings(t)) {
                content.add(findingCard(f));
                content.add(Box.createVerticalStrut(6));
            }
            added++;
        }
        // Chấp nhận yêu cầu (Interactive) hiển thị theo luồng — ở cuối dòng thời gian (nơi agent đang đứng),
        // không ghim trên đầu khó nhìn như trước. Luôn hiện (hành động BLOCKING) kể cả khi đang lọc 1 bước.
        if (pendingApproval.containsKey(t.id())) {
            content.add(Box.createVerticalStrut(8));
            content.add(approvalBanner(t, pendingApproval.get(t.id())));
            added++;
        }
        // Nâng budget khi chạm trần hiển thị theo luồng — ở cuối nội dung (nơi agent đang đứng chờ), không ghim
        // trên đầu. Luôn hiện (hành động BLOCKING) kể cả khi đang lọc 1 bước.
        if (t.state() == com.llm.injection.fuzzer.model.TaskState.RUNNING && controls != null) {
            com.llm.injection.fuzzer.core.task.TaskControl c = controls.get(t.id());
            if (c != null && c.isAwaitingBudget()) {
                content.add(Box.createVerticalStrut(8));
                content.add(budgetWaitBox(t, rt));
                added++;
            }
        }
        if (added == 0 && filter != null) {
            content.add(noticeBar("No details recorded for this step.", Theme.AMBER));
        }
        host.add(content); // cột đọc (cap MAX_CONTENT_WIDTH) nằm trong host phủ full viewport
        JScrollPane contentScroll = new JScrollPane(host);
        contentScroll.setBorder(null);
        contentScroll.getViewport().setBackground(Theme.PANEL);
        contentScroll.getVerticalScrollBar().setUnitIncrement(16);
        contentScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        // Vị trí cuộn được khôi phục đồng bộ ở renderDetail() (sau validate) để không nháy. invokeLater dưới
        // đây chỉ là lưới an toàn: nếu scrollbar max chưa sẵn lúc set đồng bộ thì chỉnh lại cùng giá trị
        // (không gây nhảy nhìn thấy). Giữ progressContentScroll/taskContentScroll cho GĐ3.
        progressContentScroll = contentScroll;
        taskContentScroll.put(t.id(), contentScroll); // để GĐ3 bắt/khôi phục scroll đúng task
        SwingUtilities.invokeLater(() -> {
            javax.swing.JScrollBar vb = contentScroll.getVerticalScrollBar();
            vb.setValue(contentWasAtBottom ? vb.getMaximum() : Math.min(savedContentScroll, vb.getMaximum()));
        });

        // BorderLayout WEST cố định 252px — không dùng JSplitPane (divider nhảy sau khi scan xong).
        railScroll.setPreferredSize(new Dimension(252, 10));
        railScroll.setMinimumSize(new Dimension(252, 10));
        JPanel body = new JPanel(new BorderLayout());
        body.setBackground(Theme.PANEL);
        body.add(railScroll, BorderLayout.WEST);
        body.add(contentScroll, BorderLayout.CENTER);
        return body;
    }

    /**
     * Một bước rail: {@code active} = đang chạy (icon ◉); {@code highlight} = đang xem (nền sáng + viền +
     * chữ đậm) — bước đang chạy khi chưa chọn, hoặc bước người dùng click để xem. {@code key} = pha để lọc.
     */
    private JComponent railStep(String key, String phase, String label, boolean active, boolean past,
            boolean highlight, boolean hasContent) {
        // Cao động theo số dòng wrap (nhãn AI dài tự xuống dòng, không bị cắt); không để BoxLayout kéo giãn.
        JPanel step = new JPanel(new BorderLayout(8, 0)) {
            @Override
            public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
        };
        step.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        MouseAdapter click = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                onRailClick(key, hasContent);
            }
        };
        step.addMouseListener(click);
        step.setOpaque(highlight);
        step.setBackground(Theme.SELECTION);
        step.setBorder(BorderFactory.createCompoundBorder(
                highlight ? BorderFactory.createMatteBorder(0, 3, 0, 0, Theme.ACCENT)
                          : BorderFactory.createEmptyBorder(0, 3, 0, 0),
                BorderFactory.createEmptyBorder(5, 6, 5, 8)));
        Color actor = actorColor(phase);
        // Icon rõ nghĩa theo trạng thái: ✓ đã xong · ◉ đang chạy · ○ chưa tới (to hơn, dễ đọc).
        NavIcon.Kind kind;
        Color iconColor;
        if (active) {
            kind = NavIcon.Kind.RING;    // đang ở bước này
            iconColor = Theme.ACCENT;
        } else if (past) {
            kind = NavIcon.Kind.CHECK;   // đã hoàn tất
            iconColor = actor;
        } else {
            kind = NavIcon.Kind.CIRCLE;  // chưa chạy
            iconColor = Widgets.mix(actor, Theme.PANEL, 0.5);
        }
        JLabel dot = new JLabel();
        dot.setIcon(new NavIcon(kind, 15, iconColor));
        dot.setVerticalAlignment(SwingConstants.TOP); // icon bám dòng đầu khi nhãn wrap nhiều dòng
        dot.setBorder(Theme.pad(1, 0, 0, 0));
        dot.addMouseListener(click);
        // Nhãn tự xuống dòng (WrapText tự vẽ, bề rộng cố định) thay vì cắt "…" — tiêu đề AI dài vẫn hiện
        // đủ. Không dùng HTML vì Burp tắt render HTML trong JLabel (sẽ lộ nguyên chuỗi <html>…).
        Color nameColor = highlight ? Theme.TEXT : (past ? Theme.MUTED : Theme.MUTED2);
        java.awt.Font nameFont = highlight ? Theme.SANS_BOLD : Theme.SANS;
        WrapText name = new WrapText(label, nameColor, nameFont, RAIL_LABEL_W);
        name.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        name.addMouseListener(click);
        step.add(dot, BorderLayout.WEST);
        step.add(name, BorderLayout.CENTER);
        step.setAlignmentX(Component.LEFT_ALIGNMENT);
        return step;
    }

    /** Bề rộng (px) vùng chữ nhãn rail để WrapText tự wrap — khớp rail 252px trừ icon/scrollbar/padding. */
    private static final int RAIL_LABEL_W = 160;

    private void onRailClick(String key, boolean hasContent) {
        timelineWindowExtra = 0; // đổi bước/filter → về window cơ bản (tránh giữ window phình của view trước)
        selectedRailKey = nextRailSelection(selectedRailKey, key);
        progressNotice = selectedRailKey == null || hasContent
                ? null
                : railJumpNotice(key, false);
        renderDetail();
    }

    private boolean isRailActive(String key, int phaseIndex, TaskRuntime rt) {
        if (selectedRailKey != null) {
            return key.equals(selectedRailKey);
        }
        if ("PROMPT".equals(key)) {
            return rt.phaseIndex < 0;
        }
        return phaseIndex == rt.phaseIndex;
    }

    /** Thanh thông báo khi click bước / finish (Burp: icon vẽ tay, không dùng glyph). */
    private JComponent noticeBar(String text, Color accent) {
        Widgets.Card card = new Widgets.Card(6, Widgets.mix(accent, Theme.BG, 0.86), accent);
        card.setLayout(new BorderLayout(8, 0));
        card.setBorder(Theme.pad(8, 10, 8, 10));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        JLabel l = new JLabel(text);
        l.setIcon(new NavIcon(NavIcon.Kind.INFO, 14, accent));
        l.setIconTextGap(8);
        l.setForeground(Theme.TEXT);
        l.setFont(Theme.SANS);
        card.add(l, BorderLayout.CENTER);
        return card;
    }

    /** Notice windowing: N mục timeline cũ bị ẩn ở view tổng → CLICK để "load earlier" thêm 1 khối (bounded,
     *  không lag: 1 lần/khối, không phải mỗi giây), hoặc xem từng bước qua rail trái. */
    private JComponent timelineHiddenNotice(int hidden) {
        int chunk = Math.min(hidden, TIMELINE_WINDOW);
        JLabel l = small("▲ " + hidden + " earlier entries hidden - click to load " + chunk
                + " more (or a step on the left)", Theme.MUTED2);
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        l.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        l.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                timelineWindowExtra += TIMELINE_WINDOW; // mở thêm 1 khối → dựng lại view (bounded theo window mới)
                renderDetail();
            }
        });
        return l;
    }

    /** Spinner "Generating…" — chỉ khi task RUNNING (prototype, không phải pha). */
    private static JComponent generatingRow() {
        JPanel step = new JPanel(new BorderLayout(8, 0));
        step.setOpaque(false);
        step.setBorder(BorderFactory.createEmptyBorder(5, 9, 5, 8));
        com.llm.injection.fuzzer.ui.theme.Spinner spin =
                new com.llm.injection.fuzzer.ui.theme.Spinner(16, Theme.MUTED); // xoay tròn (animation)
        JLabel name = new JLabel("Generating...");
        name.setForeground(Theme.MUTED);
        name.setFont(Theme.SANS);
        step.add(spin, BorderLayout.WEST);
        step.add(name, BorderLayout.CENTER);
        step.setAlignmentX(Component.LEFT_ALIGNMENT);
        step.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        return step;
    }

    /** Banner "Awaiting approval" (Interactive mode) với Approve/Edit/Skip. */
    private JComponent approvalBanner(Task t,
            com.llm.injection.fuzzer.core.event.ApprovalRequestedEvent ev) {
        Widgets.Card card = new Widgets.Card(8, Widgets.mix(Theme.AMBER, Theme.BG, 0.82), Theme.AMBER);
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBorder(Theme.pad(10, 12, 10, 12));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel h = new JLabel("Awaiting approval (Interactive mode)");
        h.setIcon(new NavIcon(NavIcon.Kind.RING, 14, Theme.AMBER));
        h.setForeground(Theme.AMBER);
        h.setFont(Theme.SANS_BOLD);
        h.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(h);
        JComponent msg = para("The agent wants to send this payload to " + ev.param()
                + ". The task is paused here (the Time budget does NOT count while awaiting) "
                + "- Approve, edit then Approve, or Skip:", Theme.TEXT, 64);
        card.add(msg);
        JTextArea pl = new JTextArea(ev.payload());
        pl.setEditable(true);
        pl.setBackground(Theme.BG);
        pl.setForeground(Theme.TEXT);
        pl.setFont(Theme.MONO);
        pl.setBorder(Theme.pad(4, 6, 4, 6));
        pl.setAlignmentX(Component.LEFT_ALIGNMENT);
        pl.setMaximumSize(new Dimension(Integer.MAX_VALUE, 48));
        card.add(pl);
        card.add(Box.createVerticalStrut(6));
        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        btns.setOpaque(false);
        btns.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton approve = Widgets.button("Approve", Widgets.Kind.ACCENT);
        approve.addActionListener(a -> {
            com.llm.injection.fuzzer.core.task.TaskControl c = controls == null ? null : controls.get(t.id());
            if (c != null) {
                if (!pl.getText().equals(ev.payload())) {
                    c.approveEdited(pl.getText());
                } else {
                    c.approve();
                }
            }
            pendingApproval.remove(t.id());
            renderDetail();
        });
        JButton skip = Widgets.button("Skip", Widgets.Kind.FLAT);
        skip.addActionListener(a -> {
            com.llm.injection.fuzzer.core.task.TaskControl c = controls == null ? null : controls.get(t.id());
            if (c != null) {
                c.skip();
            }
            pendingApproval.remove(t.id());
            renderDetail();
        });
        btns.add(approve);
        btns.add(skip);
        card.add(btns);
        return card;
    }

    /** Khối tóm tắt khi task xong: summary + stat cards FINDINGS/REQUESTS/TOKENS/TIME (mockup Completed). */
    private JComponent summarySection(Task t, TaskRuntime rt) {
        JPanel box = new JPanel();
        box.setLayout(new BoxLayout(box, BoxLayout.Y_AXIS));
        box.setOpaque(false);
        box.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (t.summary() != null && !t.summary().isEmpty()) {
            JComponent sum = para(t.summary(), Theme.TEXT, 70);
            box.add(sum);
            box.add(Box.createVerticalStrut(8));
        }
        JPanel cards = new JPanel(new GridLayout(1, 4, 8, 0));
        cards.setOpaque(false);
        cards.setAlignmentX(Component.LEFT_ALIGNMENT);
        cards.setMaximumSize(new Dimension(Integer.MAX_VALUE, 72));
        // Giữ ref value-label để tickClock cập nhật REALTIME mỗi giây (đồng bộ top bar). Time dùng liveElapsed
        // (đồng hồ chạy thực) chứ không dùng rt.elapsedMs (giá trị event cũ → trễ như ảnh: summary 1:21 vs top 1:28).
        Widgets.Card findingsCard = Widgets.statCard("Findings", Integer.toString(t.findings().size()));
        Widgets.Card reqCard = Widgets.statCard("Requests", rt.requests + " / " + effMaxRequests(rt));
        Widgets.Card tokCard = Widgets.statCard("Tokens", fmtK(rt.tokens) + " / " + fmtK(effMaxTokens(rt)));
        Widgets.Card timeCard = Widgets.statCard("Time", fmtTime(liveElapsed(t, rt)));
        sumFindingsVal = Widgets.statCardValue(findingsCard);
        sumReqVal = Widgets.statCardValue(reqCard);
        sumTokVal = Widgets.statCardValue(tokCard);
        sumTimeVal = Widgets.statCardValue(timeCard);
        cards.add(findingsCard);
        cards.add(reqCard);
        cards.add(tokCard);
        cards.add(timeCard);
        box.add(cards);
        // "Stop reason" chỉ hiện khi task đã dừng (không hiện "started" oan lúc đang chạy/tạm dừng).
        boolean done = t.state() != com.llm.injection.fuzzer.model.TaskState.RUNNING
                && t.state() != com.llm.injection.fuzzer.model.TaskState.PAUSED
                && t.state() != com.llm.injection.fuzzer.model.TaskState.QUEUED;
        if (done && rt.stopReason != null && !rt.stopReason.isEmpty() && !"started".equals(rt.stopReason)) {
            box.add(Box.createVerticalStrut(6));
            JComponent sr = small("Stop reason: " + prettyStop(rt.stopReason), Theme.MUTED2);
            sr.setAlignmentX(Component.LEFT_ALIGNMENT);
            box.add(sr);
        }
        return box;
    }

    /** Diễn giải mã stopReason sang câu người đọc (bám design footer). */
    private static String prettyStop(String reason) {
        if (reason == null) {
            return "report";
        }
        String r = reason.toLowerCase(Locale.ROOT);
        if (r.contains("target_unreachable") || r.contains("unreachable")) {
            return "target not reachable (lab down / host wrong / out of reach)";
        }
        if (r.contains("max_requests")) {
            return "budget (max requests)";
        }
        if (r.contains("max_tokens")) {
            return "budget (max tokens)";
        }
        if (r.contains("max_time")) {
            return "budget (max time)";
        }
        if (r.contains("no_progress") || r.contains("no signal") || r.contains("no_signal")) {
            return "no signal (no progress)";
        }
        if (r.contains("budget")) {
            return "budget";
        }
        if (r.equals("report")) {
            return "prioritised params exhausted (budget not reached)";
        }
        if (r.contains("error") || r.contains("failed") || r.contains("exception")) {
            return "stopped on error";
        }
        if (r.contains("stopped")) {
            return "stopped by user";
        }
        return reason;
    }

    /** Box khi task chạm trần đang chờ (running): nâng budget để chạy tiếp cùng task, hoặc Finish để dừng. */
    private JComponent budgetWaitBox(Task t, TaskRuntime rt) {
        Widgets.Card card = new Widgets.Card(8, Widgets.mix(Theme.AMBER, Theme.BG, 0.86), Theme.AMBER);
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBorder(Theme.pad(10, 12, 10, 12));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 220));
        JLabel h = new JLabel("Paused: budget ceiling reached");
        h.setIcon(new NavIcon(NavIcon.Kind.WARN, 16, Theme.AMBER));
        h.setIconTextGap(8);
        h.setForeground(Theme.AMBER);
        h.setFont(Theme.SANS_BOLD);
        h.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(h);
        // Nêu rõ tài nguyên nào chạm trần (request / token / time) để người dùng biết cần nới cái gì.
        int nf = t.findings().size();
        card.add(flowText("Reached the budget ceiling (" + budgetCeilingDetail(t, rt) + "). "
                + nf + (nf == 1 ? " finding" : " findings") + " confirmed so far.", Theme.TEXT));
        card.add(Box.createVerticalStrut(3));
        // Không lặp mô tả 2 nút bằng bullet (đã rõ ở nhãn nút): 1 câu gọn hướng dẫn chọn.
        card.add(flowText("Raise the budget to keep scanning this task, or finish and export what was found.",
                Theme.MUTED));
        card.add(Box.createVerticalStrut(8));
        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btns.setOpaque(false);
        btns.setAlignmentX(Component.LEFT_ALIGNMENT);
        btns.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        // 1 luồng: nút Increase mở popup chỉnh request/token/time rồi áp cho đúng task này + chạy tiếp
        // (gộp "Open Settings"+"Increase" cũ → bớt bước, bớt bug stale/áp-nhầm-trần).
        // Nút mở popup chỉnh request/token/time rồi continue (nút "Increase & continue" nằm trong popup).
        JButton inc = Widgets.button("Increase budget", Widgets.Kind.ACCENT);
        inc.setToolTipText("Add requests / tokens / time for this task, then keep scanning");
        inc.addActionListener(a -> promptIncreaseBudget(t, rt));
        JButton fin = Widgets.button("Finish & report", Widgets.Kind.FLAT);
        fin.setToolTipText("Stop the task now and export a report for what has been scanned");
        fin.addActionListener(a -> {
            if (controls != null) {
                controls.stop(t.id()); // dừng hẳn → Report → done (vẫn ghi báo cáo cho task)
            }
            TaskRuntime r = runtimes.computeIfAbsent(t.id(), k -> new TaskRuntime());
            r.finishing = true; // phản hồi ngay: footer/box hiện "đang kết thúc"
            progressNotice = FINISH_NOTICE;
            renderDetail();
        });
        btns.add(inc);
        btns.add(fin);
        card.add(btns);
        return card;
    }

    /**
     * Popup "Increase budget & continue": cho user nhập request/token/time muốn thêm cho chính task này rồi áp
     * + chạy tiếp ngay (1 luồng, thay cho Open-Settings-rồi-quay-lại). Chỉ hiện ô của chiều đang bị cap
     * (raiseBudget chỉ nâng chiều limit>0); pre-fill bằng default Settings. OK → grantBudget → resume.
     */
    private void promptIncreaseBudget(Task t, TaskRuntime rt) {
        java.awt.Window owner = javax.swing.SwingUtilities.getWindowAncestor(root);
        JDialog dlg = new JDialog(owner, "Increase budget - this task",
                java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        dlg.setDefaultCloseOperation(javax.swing.WindowConstants.DISPOSE_ON_CLOSE);

        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBackground(Theme.PANEL);
        panel.setBorder(Theme.pad(16, 18, 14, 18));

        // Không lặp tiêu đề: window title đã là "Increase budget — this task". Chỉ 1 dòng giải thích +
        // nhắc trần đã chạm để user biết nên nới chiều nào.
        JComponent sub = flowText("Add to this task's budget, then keep scanning.  "
                + "Reached: " + budgetCeilingDetail(t, rt) + ".", Theme.TEXT);
        sub.setAlignmentX(Component.LEFT_ALIGNMENT);
        panel.add(sub);
        panel.add(Box.createVerticalStrut(14));

        boolean capReq = effMaxRequests(rt) > 0;
        boolean capTok = effMaxTokens(rt) > 0;
        boolean capTime = settings.maxTimeMin() > 0;
        if (!capReq && !capTok && !capTime) { // fallback hiếm: cho chỉnh cả 3
            capReq = capTok = capTime = true;
        }
        JTextField reqF = new JTextField(Integer.toString(Math.max(50, settings.maxRequests())));
        JTextField tokF = new JTextField(Long.toString(Math.max(0, settings.budgetTokens())));
        JTextField timeF = new JTextField(Integer.toString(Math.max(0, settings.maxTimeMin())));
        Forms.field(reqF, tokF, timeF);
        if (capReq) {
            addBudgetField(panel, "Add requests", reqF);
        }
        if (capTok) {
            addBudgetField(panel, "Add tokens", tokF);
        }
        if (capTime) {
            addBudgetField(panel, "Add time (minutes)", timeF);
        }

        panel.add(Box.createVerticalStrut(14));
        JPanel row = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        row.setOpaque(false);
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        JButton cancel = Widgets.button("Cancel", Widgets.Kind.FLAT);
        cancel.addActionListener(a -> dlg.dispose());
        final boolean fReq = capReq;
        final boolean fTok = capTok;
        final boolean fTime = capTime;
        JButton ok = Widgets.button("Increase & continue", Widgets.Kind.ACCENT);
        ok.addActionListener(a -> {
            int gReq = fReq ? Math.max(0, Forms.parseInt(reqF.getText(), 0)) : 0;
            long gTok = fTok ? Math.max(0, Forms.parseLong(tokF.getText(), 0)) : 0;
            long gTime = fTime ? Math.max(0, (long) Forms.parseInt(timeF.getText(), 0)) * 60_000L : 0;
            com.llm.injection.fuzzer.core.task.TaskControl c = controls == null ? null : controls.get(t.id());
            if (c != null) {
                c.grantBudget(gReq, gTok, gTime); // áp cho đúng task này → wake awaitBudgetDecision → chạy tiếp
            }
            dlg.dispose();
            renderDetail();
        });
        row.add(cancel);
        row.add(ok);
        panel.add(row);

        dlg.setContentPane(panel);
        dlg.getRootPane().setDefaultButton(ok);
        dlg.getRootPane().registerKeyboardAction(e -> dlg.dispose(),
                javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        dlg.pack();
        dlg.setLocationRelativeTo(root);
        dlg.setVisible(true);
    }

    /** 1 hàng field trong popup budget: nhãn trên + ô nhập, cao cố định để BoxLayout không kéo giãn. */
    private void addBudgetField(JPanel panel, String label, JTextField field) {
        JPanel p = Forms.labelled(label, field);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 52));
        panel.add(p);
        panel.add(Box.createVerticalStrut(8));
    }

    /** Mô tả tài nguyên đã chạm trần (request/token/time) cho box budget — người dùng biết cần nới cái gì. */
    private String budgetCeilingDetail(Task t, TaskRuntime rt) {
        java.util.List<String> hit = new java.util.ArrayList<>();
        int maxReq = effMaxRequests(rt);
        if (maxReq > 0 && rt.requests >= maxReq) {
            hit.add("request " + rt.requests + "/" + maxReq);
        }
        long maxTok = effMaxTokens(rt);
        if (maxTok > 0 && rt.tokens >= maxTok) {
            hit.add("token " + fmtK(rt.tokens) + "/" + fmtK(maxTok));
        }
        long maxTimeMs = settings.maxTimeMin() > 0 ? settings.maxTimeMin() * 60_000L : 0L;
        long elapsed = liveElapsed(t, rt);
        if (maxTimeMs > 0 && elapsed >= maxTimeMs) {
            hit.add("time " + fmtTime(elapsed) + "/" + fmtTime(maxTimeMs));
        }
        if (hit.isEmpty()) {
            // Trần đã chạm nhưng không khớp mốc hiển thị (vd nới rồi lại chạm) → nêu usage hiện tại.
            return "request " + rt.requests + "/" + Math.max(1, maxReq);
        }
        return String.join(", ", hit);
    }

    /**
     * Box kết quả cuối khi task dừng: card lỗi (đỏ) — luôn hiện mọi view; hoặc "No SQL injection found" (info) —
     * chỉ khi {@code resultView} (view tổng/bước REPORT), không dính vào từng step. null nếu không cần.
     */
    private JComponent doneStateBox(Task t, TaskRuntime rt, boolean resultView) {
        String reason = rt.stopReason == null ? "" : rt.stopReason;
        String reasonLc = reason.toLowerCase(Locale.ROOT);
        // Lỗi (LLM/mạng…) → box đỏ với nguyên nhân thật — không hiện "No SQLi found" (scan chưa chạy xong).
        if (reasonLc.contains("error") || t.state() == com.llm.injection.fuzzer.model.TaskState.FAILED) {
            Widgets.Card card = new Widgets.Card(8, Widgets.mix(Theme.RED, Theme.BG, 0.86), Theme.RED);
            card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
            card.setBorder(Theme.pad(10, 12, 10, 12));
            card.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 260));
            JLabel h = new JLabel("Scan stopped on error");
            h.setIcon(new NavIcon(NavIcon.Kind.WARN, 16, Theme.RED));
            h.setIconTextGap(8);
            h.setForeground(Theme.RED);
            h.setFont(Theme.SANS_BOLD);
            h.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.add(h);
            String detail = reason.replaceFirst("(?i)^(stopped on error:|error:)\\s*", "").trim();
            card.add(flowText(detail.isEmpty() ? "The agent could not finish (LLM/network error)." : detail,
                    Theme.TEXT));
            card.add(flowText("This is NOT a \"no vulnerability\" result - the scan did not complete. Check the "
                    + "LLM provider in Settings, then see Burp → Extensions → LLM Injection Fuzzer → "
                    + "Errors for the full stack trace.", Theme.MUTED));
            card.add(Box.createVerticalStrut(8));
            JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
            btns.setOpaque(false);
            btns.setAlignmentX(Component.LEFT_ALIGNMENT);
            btns.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
            // Task lỗi = "chạy dở" → mặc định chạy lại chính nó (tại chỗ); vẫn cho tạo task mới nếu muốn.
            JButton retry = Widgets.button("Re-run task", Widgets.Kind.ACCENT);
            retry.setToolTipText("Re-run this same task (no new task created)");
            retry.addActionListener(a -> doRerunInPlace(t, 0));
            btns.add(retry);
            JButton retryNew = Widgets.button("Re-run as new task", Widgets.Kind.FLAT);
            retryNew.setToolTipText("Create a new task from the original request/param, keeping this one as history");
            retryNew.addActionListener(a -> doRerun(t, 0));
            btns.add(retryNew);
            card.add(btns);
            return card;
        }
        // (Trần budget giờ xử lý ở card "Paused" lúc đang chạy — budgetWaitBox; done-state không lặp lại.)
        if (t.findings().isEmpty()) {
            if (!resultView) {
                return null; // "No SQL injection found" là kết quả tổng → không hiện khi đang lọc 1 step
            }
            Widgets.Card card = new Widgets.Card(8, Theme.PANEL, Theme.BORDER);
            card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
            card.setBorder(Theme.pad(10, 12, 10, 12));
            card.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 160));
            JLabel h = new JLabel("No SQL injection found");
            h.setIcon(new NavIcon(NavIcon.Kind.INFO, 16, Theme.MUTED));
            h.setIconTextGap(8);
            h.setForeground(Theme.TEXT);
            h.setFont(Theme.SANS_BOLD);
            h.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.add(h);
            card.add(flowText("The oracle logged no error / diff / timing signal across the tested parameters. "
                    + "Note: \"not found\" does not guarantee safety - deeper manual testing or a higher "
                    + "budget may be needed.", Theme.MUTED));
            return card;
        }
        return null; // completed có finding → findings hiện bên dưới, không cần box
    }

    /** Header Findings + pill đếm theo severity (mockup "1 Critical · 2 High…"). */
    private static int severityRank(Finding f) {
        switch (f.severity().name()) {
            case "CRITICAL":
                return 0;
            case "HIGH":
                return 1;
            case "MEDIUM":
                return 2;
            case "LOW":
                return 3;
            case "INFO":
                return 4;   // mức thấp nhất của Severity enum (sau LOW)
            default:
                return 5;    // không rõ
        }
    }

    /** Thứ tự findings như đang hiển thị (dùng chung cho list + điều hướng prev/next ở Finding detail). */
    private List<Finding> orderedFindings(Task t) {
        List<Finding> fs = new ArrayList<>(t.findings());
        if (sortBySeverity) {
            fs.sort(java.util.Comparator.comparingInt(MainTab::severityRank));
        }
        return fs;
    }

    private JComponent findingsHeader(List<Finding> findings) {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setOpaque(false);
        bar.setAlignmentX(Component.LEFT_ALIGNMENT);
        bar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        // WEST: "Findings" + "N confirmed".
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.setOpaque(false);
        JLabel h = new JLabel("Findings");
        h.setForeground(Theme.TEXT);
        h.setFont(Theme.SANS_BOLD);
        left.add(h);
        left.add(Widgets.pill(findings.size() + " confirmed", Theme.GREEN));
        bar.add(left, BorderLayout.WEST);
        // EAST: pill đếm severity + "Sort: severity".
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.setOpaque(false);
        int crit = 0;
        int high = 0;
        int med = 0;
        int low = 0;
        int info = 0;
        for (Finding f : findings) {
            switch (severityRank(f)) {
                case 0: crit++; break;
                case 1: high++; break;
                case 2: med++; break;
                case 3: low++; break;
                default: info++; // INFO + không rõ
            }
        }
        if (crit > 0) {
            right.add(Widgets.pill(crit + " Critical", Theme.RED));
        }
        if (high > 0) {
            right.add(Widgets.pill(high + " High", Theme.GREEN));
        }
        if (med > 0) {
            right.add(Widgets.pill(med + " Medium", Theme.AMBER));
        }
        if (low > 0) {
            right.add(Widgets.pill(low + " Low", Theme.BLUE));
        }
        if (info > 0) {
            right.add(Widgets.pill(info + " Info", Theme.MUTED));
        }
        if (findings.size() > 1) {
            JButton sort = new JButton("Sort: " + (sortBySeverity ? "severity" : "found"));
            sort.setIcon(new NavIcon(NavIcon.Kind.CHEVRON_DOWN, 12, Theme.MUTED));
            sort.setHorizontalTextPosition(SwingConstants.LEFT);
            sort.setFocusPainted(false);
            sort.setContentAreaFilled(false);
            sort.setOpaque(false); // tránh hộp nền vuông tối ở FlatLaf (Burp)
            sort.setBorderPainted(false);
            sort.setForeground(Theme.MUTED);
            Widgets.lockTextColor(sort); // giữ chữ sáng khi nhấn/giữ
            sort.setFont(Theme.SANS);
            sort.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            sort.addActionListener(a -> {
                sortBySeverity = !sortBySeverity;
                renderDetail();
            });
            right.add(sort);
        }
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    /** Ngưỡng request của một cụm: trên mức này (dò hàng loạt như PROBE) → thu gọn, hiện vài dòng + "Xem tất cả". */
    private static final int CLUSTER_COLLAPSE_OVER = 6;

    /**
     * Một cụm request của một bước: danh sách từng request bung được (bấm 1 dòng → hiện cặp Request|Response
     * đối xứng riêng của nó, editor lazy). Cụm dò hàng loạt (&gt;{@link #CLUSTER_COLLAPSE_OVER}) thu gọn +
     * "Xem tất cả" bung inline. {@code key} = tiền tố editor (ổn định qua rebuild).
     */
    private JComponent resultsSection(List<com.llm.injection.fuzzer.model.Attempt> list, String key) {
        final com.llm.injection.fuzzer.model.Attempt[] sel = {list.isEmpty() ? null : list.get(0)};

        // Header cụm: "Requests · N sends" + Send to Intruder (dòng đang chọn / dòng đầu).
        JPanel hrow = new JPanel(new BorderLayout(8, 0));
        hrow.setBackground(Theme.PANEL2);
        hrow.setBorder(Theme.pad(4, 10, 4, 8));
        hrow.add(titleCount("Requests", list.size() + " sends"), BorderLayout.CENTER);
        JButton toIntr = Widgets.button("Send to Intruder", Widgets.Kind.ACCENT);
        toIntr.addActionListener(a -> doSendToIntruder(selectedTask(), sel[0]));
        hrow.add(toIntr, BorderLayout.EAST);

        JPanel rows = new JPanel();
        rows.setLayout(new BoxLayout(rows, BoxLayout.Y_AXIS));
        rows.setOpaque(false);

        // Dựng tất cả dòng (nhẹ — editor lazy), nhưng ẩn dòng vượt ngưỡng khi thu gọn → toggle chỉ đổi
        // visible, không dựng lại (giữ trạng thái dòng đã mở).
        boolean mass = list.size() > CLUSTER_COLLAPSE_OVER;
        int initShown = mass ? 4 : list.size();
        List<JComponent> rowComps = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) {
            JComponent r = attemptRow(list.get(i), key, sel);
            if (i >= initShown) {
                r.setVisible(false); // ẩn khi thu gọn
            }
            rowComps.add(r);
            rows.add(r);
        }
        if (mass) {
            boolean[] expanded = {false};
            JButton toggle = flatLink("Show all " + list.size() + " requests  ▾");
            toggle.addActionListener(a -> {
                expanded[0] = !expanded[0];
                for (int i = initShown; i < rowComps.size(); i++) {
                    rowComps.get(i).setVisible(expanded[0]);
                }
                toggle.setText(expanded[0] ? "Collapse  ▴"
                        : "Show all " + list.size() + " requests  ▾");
                rows.revalidate();
                rows.repaint();
            });
            JPanel moreRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 2));
            moreRow.setOpaque(false);
            moreRow.setAlignmentX(Component.LEFT_ALIGNMENT);
            moreRow.add(toggle);
            rows.add(moreRow);
        }

        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(Theme.PANEL);
        card.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(hrow, BorderLayout.NORTH);
        JPanel body = new JPanel(new BorderLayout());
        body.setOpaque(false);
        body.add(columnHeaderRow(), BorderLayout.NORTH); // hàng tiêu đề cột (#, Payload, Stat, Δt, Verdict)
        body.add(rows, BorderLayout.CENTER);
        card.add(body, BorderLayout.CENTER);

        // Bọc để BoxLayout dọc của cột nội dung không kéo giãn chiều cao (cao vừa nội dung).
        JPanel box = new JPanel(new BorderLayout()) {
            @Override
            public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
        };
        box.setOpaque(false);
        box.setAlignmentX(Component.LEFT_ALIGNMENT);
        box.add(card, BorderLayout.NORTH);
        return box;
    }

    // Bề rộng cột cố định để header & mọi dòng data căn thẳng tuyệt đối (trước đây header dùng layout khác → lệch).
    private static final int COL_LEFT_W = 92;   // chevron + chấm + #seq
    private static final int COL_STAT_W = 46;
    private static final int COL_DT_W = 58;
    private static final int COL_VER_W = 96;     // đủ pill "Confirmed"

    /** Bọc {@code inner} vào ô bề rộng cố định {@code w}, canh ngang {@code halign} (cho JLabel). */
    private static JComponent fixedCell(JComponent inner, int w, int halign) {
        if (inner instanceof JLabel) {
            ((JLabel) inner).setHorizontalAlignment(halign);
        }
        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(inner, BorderLayout.CENTER);
        p.setPreferredSize(new Dimension(w, 22));
        p.setMinimumSize(new Dimension(w, 0));
        p.setMaximumSize(new Dimension(w, Integer.MAX_VALUE));
        return p;
    }

    /** Ô cột cố định bề rộng nhưng giữ độ rộng tự nhiên của con + căn giữa (cho pill verdict không bị kéo giãn). */
    private static JComponent fixedCellCentered(JComponent inner, int w) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.CENTER, 0, 0));
        p.setOpaque(false);
        p.add(inner);
        p.setPreferredSize(new Dimension(w, 22));
        p.setMinimumSize(new Dimension(w, 0));
        p.setMaximumSize(new Dimension(w, Integer.MAX_VALUE));
        return p;
    }

    /** Lưới cột chung cho header & từng dòng request: [left cố định] [payload co giãn] [stat][Δt][verdict cố định]. */
    private JComponent rowGrid(JComponent left, JComponent payload, JComponent stat, JComponent dt,
            JComponent verdict) {
        JPanel p = new JPanel(new BorderLayout(6, 0));
        p.setOpaque(false);
        p.add(fixedCell(left, COL_LEFT_W, SwingConstants.LEFT), BorderLayout.WEST);
        p.add(payload, BorderLayout.CENTER);
        JPanel east = new JPanel();
        east.setLayout(new BoxLayout(east, BoxLayout.X_AXIS));
        east.setOpaque(false);
        east.add(fixedCell(stat, COL_STAT_W, SwingConstants.LEFT)); // đồng bộ: tất cả cột căn trái
        east.add(Box.createHorizontalStrut(14));
        east.add(fixedCell(dt, COL_DT_W, SwingConstants.LEFT));
        east.add(Box.createHorizontalStrut(12)); // tách Δt khỏi Verdict (pill) để không dính/đè
        east.add(fixedCellCentered(verdict, COL_VER_W)); // pill giữ độ rộng tự nhiên + căn giữa cột (đều, đẹp)
        p.add(east, BorderLayout.EAST);
        return p;
    }

    /** Hàng tiêu đề cột (dùng chung lưới {@link #rowGrid}) → căn thẳng với data. */
    private JComponent columnHeaderRow() {
        JLabel hash = hdrLabel("#");
        hash.setBorder(Theme.pad(0, 34, 0, 0)); // thụt ~ chevron+chấm để thẳng với #seq
        JComponent h = rowGrid(hash, hdrLabel("Payload"), hdrLabel("Stat"), hdrLabel("Δt"),
                hdrLabel("Verdict"));
        h.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 1, 0, Theme.BORDER), Theme.pad(3, 8, 3, 8)));
        return h;
    }

    private static JLabel hdrLabel(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(Theme.MUTED);
        l.setFont(Theme.SANS_BOLD);
        return l;
    }

    /** Một nút dạng "link" phẳng (chữ accent, không viền) cho hành động phụ trong dòng. */
    private static JButton flatLink(String text) {
        JButton b = new JButton(text);
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setBorder(Theme.pad(6, 10, 6, 10));
        b.setForeground(Theme.ACCENT);
        b.setFont(Theme.SANS_BOLD);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        Widgets.lockTextColor(b); // flatLink — giữ chữ sáng khi nhấn/giữ
        return b;
    }

    /**
     * Một dòng request bung được: tóm tắt (payload · stat · Δt · verdict) luôn hiện; bấm → bung cặp
     * Request|Response đối xứng riêng của request đó (editor Burp lazy, key riêng theo seq).
     */
    private JComponent attemptRow(com.llm.injection.fuzzer.model.Attempt at, String keyBase,
            com.llm.injection.fuzzer.model.Attempt[] sel) {
        JPanel row = new JPanel(new BorderLayout()) {
            @Override
            public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
        };
        row.setOpaque(false);
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        row.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        Color vc = verdictColor(at.verdict());
        JLabel chevron = new JLabel(new NavIcon(NavIcon.Kind.CHEVRON_DOWN, 12, Theme.MUTED2));
        chevron.setBorder(Theme.pad(0, 0, 0, 5));
        JLabel seq = new JLabel("#" + at.seq());
        seq.setForeground(Theme.MUTED2);
        seq.setFont(Theme.SANS);
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 3, 0));
        left.setOpaque(false);
        left.add(chevron);
        left.add(dotLabel(" ", vc)); // chấm màu verdict
        left.add(seq);
        JLabel payload = new JLabel(ellipsize(at.payload().isEmpty() ? "(empty)" : at.payload(), 60));
        payload.setForeground(Theme.TEXT);
        payload.setFont(Theme.MONO);
        payload.setToolTipText(at.payload());
        JLabel stat = new JLabel(at.status() == 0 ? "-" : String.valueOf(at.status()));
        stat.setForeground(at.status() >= 500 ? Theme.AMBER
                : (at.status() >= 200 && at.status() < 400 ? Theme.GREEN : Theme.MUTED));
        stat.setFont(Theme.MONO);
        JLabel dt = new JLabel(String.format("%.2fs", at.elapsedMs() / 1000.0));
        dt.setForeground(Theme.MUTED2);
        dt.setFont(Theme.MONO);

        JComponent head = rowGrid(left, payload, stat, dt, Widgets.pill(at.verdict(), vc)); // lưới cột chung
        head.setBorder(Theme.pad(5, 8, 5, 8));
        head.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel body = new JPanel(new BorderLayout());
        body.setOpaque(false);
        body.setVisible(false);
        boolean[] open = {false};
        boolean[] built = {false};
        head.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                open[0] = !open[0];
                if (open[0] && !built[0]) {
                    body.add(reqRespViewFor(at, keyBase + ":" + at.seq()), BorderLayout.CENTER);
                    built[0] = true;
                }
                sel[0] = at; // Send to Intruder dùng dòng vừa mở
                body.setVisible(open[0]);
                chevron.setIcon(new NavIcon(
                        open[0] ? NavIcon.Kind.CHEVRON_UP : NavIcon.Kind.CHEVRON_DOWN, 12, Theme.MUTED2));
                row.revalidate();
                row.repaint();
            }
        });

        row.add(head, BorderLayout.NORTH);
        row.add(body, BorderLayout.CENTER);
        return row;
    }

    /** Khung Request|Response đối xứng của một request (editor Burp lazy + toolbar Expand / Send to Repeater). */
    private JComponent reqRespViewFor(com.llm.injection.fuzzer.model.Attempt at, String editorKey) {
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.setBackground(Theme.BG);
        wrap.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        JPanel tb = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        tb.setOpaque(false);
        JButton expand = Widgets.button("Expand", Widgets.Kind.FLAT);
        expand.setIcon(new NavIcon(NavIcon.Kind.EXPAND, 14, Theme.TEXT));
        expand.addActionListener(a -> showReqRespDialog(at));
        tb.add(expand);
        if (sendToRepeater != null) {
            JButton toRep = Widgets.button("Send to Repeater", Widgets.Kind.FLAT);
            toRep.addActionListener(a -> doSendToRepeater(selectedTask(), at));
            tb.add(toRep);
        }
        wrap.add(tb, BorderLayout.NORTH);
        JComponent center;
        if (nativeEditors()) {
            center = nativeReqRespSplitFor(editorKey); // Request|Response cạnh nhau = cặp đối xứng
            showInEditorsFor(editorKey, selectedTask(), at);
        } else {
            JTextArea req = monoArea();
            req.setText(at.requestText());
            req.setCaretPosition(0);
            JTextArea resp = monoArea();
            resp.setText(at.responseText());
            resp.setCaretPosition(0);
            JSplitPane sp = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, bgScroll(req), bgScroll(resp));
            sp.setBackground(Theme.PANEL);
            sp.setOpaque(true);
            sp.setResizeWeight(0.5);
            sp.setDividerLocation(0.5);
            sp.setBorder(null);
            center = sp;
        }
        wrap.add(center, BorderLayout.CENTER);
        int h = nativeEditors() ? 300 : 170;
        wrap.setPreferredSize(new Dimension(10, h));
        return wrap;
    }

    private static JTextArea monoArea() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setBackground(Theme.BG);
        a.setForeground(Theme.TEXT);
        a.setFont(Theme.MONO);
        a.setBorder(Theme.pad(6, 8, 6, 8));
        a.setColumns(24);
        a.setRows(6);
        return a;
    }

    /** Ép BoxLayout không lấy preferred-width khổng lồ của JTable/JTextArea (tràn viền Burp). */
    private static JPanel fitWidth(int height) {
        JPanel p = new JPanel(new BorderLayout()) {
            @Override
            public Dimension getPreferredSize() {
                return new Dimension(10, height);
            }

            @Override
            public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, height);
            }

            @Override
            public Dimension getMinimumSize() {
                return new Dimension(0, height);
            }
        };
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.setOpaque(false);
        return p;
    }

    private static JScrollPane bgScroll(JComponent inner) {
        JScrollPane sp = new JScrollPane(inner);
        sp.setBorder(null);
        sp.getViewport().setBackground(Theme.BG);
        return sp;
    }

    /** Tab Request/Response nhỏ (underline accent khi active). */
    private static void reqRespTab(JButton b, boolean active) {
        b.setFocusPainted(false);
        b.setContentAreaFilled(false);
        b.setOpaque(false); // FlatLaf (Burp): opaque → tô nền vuông tối dưới nền tự vẽ → hộp đen; tắt đi
        b.setBorderPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(Theme.SANS);
        b.setForeground(active ? Theme.TEXT : Theme.MUTED);
        Widgets.lockTextColor(b); // giữ chữ sáng khi nhấn/giữ (FlatLaf không đổi sang pressedForeground tối)
        b.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, active ? 2 : 0, 0, Theme.ACCENT),
                BorderFactory.createEmptyBorder(2, 2, active ? 0 : 2, 2)));
    }

    /** Mở Request/Response của một attempt trong cửa sổ lớn (Expand) — dùng editor Burp gốc nếu có. */
    private void showReqRespDialog(com.llm.injection.fuzzer.model.Attempt at) {
        JComponent content;
        if (nativeEditors()) {
            // Cặp editor riêng cho dialog (không mượn cặp chung đang hiển thị ở view chính).
            HttpRequestEditor rq = burpUi.createHttpRequestEditor(EditorOptions.READ_ONLY);
            HttpResponseEditor rs = burpUi.createHttpResponseEditor(EditorOptions.READ_ONLY);
            rq.setRequest(buildRequest(selectedTask(), at));
            rs.setResponse(buildResponse(at));
            JSplitPane sp = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, rq.uiComponent(), rs.uiComponent());
            sp.setBackground(Theme.PANEL);
            sp.setOpaque(true);
            sp.setResizeWeight(0.5);
            sp.setPreferredSize(new Dimension(1120, 680));
            content = sp;
        } else {
            JTextArea a = monoArea();
            a.setText("=== REQUEST ===\n" + at.requestText() + "\n\n=== RESPONSE ===\n" + at.responseText());
            a.setCaretPosition(0);
            JScrollPane sc = bgScroll(a);
            sc.setPreferredSize(new Dimension(760, 560));
            content = sc;
        }
        // Owner = Frame chính của Burp → cửa sổ Expand kế thừa icon Burp Suite (thay icon Java mặc định).
        java.awt.Frame owner = (burpUi != null) ? burpUi.swingUtils().suiteFrame() : null;
        javax.swing.JDialog d = new javax.swing.JDialog(owner,
                "Request / Response - #" + at.seq() + "  (" + at.param() + ")", false);
        d.getContentPane().add(content);
        d.pack();
        d.setLocationRelativeTo(root);
        d.setVisible(true);
    }

    // ---------------- Request/Response bằng editor Burp gốc (Pretty/Raw/Hex/Inspector) ----------------

    /** true khi chạy trong Burp (có UserInterface) → dùng editor gốc; false khi headless (test) → text. */
    private boolean nativeEditors() {
        return burpUi != null;
    }

    /** Key editor theo task + ngữ cảnh (CONF/LOG/…) → mỗi task bộ editor riêng (cache view không xung đột). */
    private static String editKey(Task t, String ctx) {
        return (t == null ? "none" : t.id()) + ":" + ctx;
    }

    /** Request|Response cạnh nhau bằng cặp editor Burp riêng cho {@code key} (nhiều bảng không xung đột). */
    private JComponent nativeReqRespSplitFor(String key) {
        HttpRequestEditor rq = phaseReqEditors.computeIfAbsent(key,
                k -> burpUi.createHttpRequestEditor(EditorOptions.READ_ONLY));
        HttpResponseEditor rs = phaseRespEditors.computeIfAbsent(key,
                k -> burpUi.createHttpResponseEditor(EditorOptions.READ_ONLY));
        JSplitPane sp = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, rq.uiComponent(), rs.uiComponent());
        sp.setBackground(Theme.PANEL);
        sp.setOpaque(true);
        sp.setResizeWeight(0.5);
        sp.setDividerLocation(0.5);
        sp.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        return sp;
    }

    /** Nạp attempt vào cặp editor của {@code key}. */
    private void showInEditorsFor(String key, Task t, com.llm.injection.fuzzer.model.Attempt at) {
        HttpRequestEditor rq = phaseReqEditors.get(key);
        HttpResponseEditor rs = phaseRespEditors.get(key);
        if (rq == null || rs == null || at == null) {
            return;
        }
        rq.setRequest(buildRequest(t, at));
        rs.setResponse(buildResponse(at));
    }

    /** Request Montoya từ attempt: parse request thô nếu hợp lệ, else dựng thô để vẫn xem được. */
    private HttpRequest buildRequest(Task t, com.llm.injection.fuzzer.model.Attempt at) {
        String raw = at == null ? "" : nz(at.requestText());
        String host = t == null ? "" : t.target().host();
        try {
            if (!host.isEmpty() && raw.matches("(?s)^[A-Z]+ \\S+ HTTP/.*")) {
                return HttpRequest.httpRequest(HttpService.httpService(host, 443, true), raw);
            }
            return HttpRequest.httpRequest(raw);
        } catch (RuntimeException e) {
            return HttpRequest.httpRequest("");
        }
    }

    /** Response Montoya dựng lại từ status + content-type + body thực đã quan sát (đủ cho Inspector). */
    private HttpResponse buildResponse(com.llm.injection.fuzzer.model.Attempt at) {
        if (at == null || at.status() == 0) {
            return HttpResponse.httpResponse(""); // chưa có response (timeout/không đọc được)
        }
        String rt = nz(at.responseText());
        int blank = rt.indexOf("\n\n");
        String head = blank >= 0 ? rt.substring(0, blank) : "";
        String body = blank >= 0 ? rt.substring(blank + 2) : (rt.startsWith("HTTP") ? "" : rt);
        String contentType = "";
        for (String line : head.split("\n")) {
            if (line.regionMatches(true, 0, "Content-Type:", 0, "Content-Type:".length())) {
                contentType = line.substring("Content-Type:".length()).trim();
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(at.status()).append(' ').append(reasonPhrase(at.status())).append("\r\n");
        if (!contentType.isEmpty()) {
            sb.append("Content-Type: ").append(contentType).append("\r\n");
        }
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        sb.append("Content-Length: ").append(bodyBytes.length).append("\r\n\r\n").append(body);
        try {
            return HttpResponse.httpResponse(sb.toString());
        } catch (RuntimeException e) {
            return HttpResponse.httpResponse("");
        }
    }

    private static String reasonPhrase(int status) {
        switch (status) {
            case 200: return "OK";
            case 204: return "No Content";
            case 301: return "Moved Permanently";
            case 302: return "Found";
            case 304: return "Not Modified";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 500: return "Internal Server Error";
            default: return "";
        }
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    /** Tách dòng request-line "METHOD /path?query HTTP/1.1" → {method, path, query}; rỗng nếu không parse được. */
    private static String[] requestLine(String raw) {
        if (raw == null || raw.isEmpty()) {
            return new String[] {"", "", ""};
        }
        int nl = raw.indexOf('\n');
        String first = (nl >= 0 ? raw.substring(0, nl) : raw).trim();
        String[] parts = first.split("\\s+");
        if (parts.length < 2 || !parts[0].matches("[A-Z]+")) {
            return new String[] {"", "", ""};
        }
        String target = parts[1];
        int q = target.indexOf('?');
        String path = q >= 0 ? target.substring(0, q) : target;
        String query = q >= 0 ? target.substring(q + 1) : "";
        return new String[] {parts[0], path, query};
    }

    /** Màu theo verdict (bám design): Confirmed xanh · Signal cam · Control xanh dương · None/Baseline xám. */
    private static Color verdictColor(String v) {
        if (v == null) {
            return Theme.MUTED2;
        }
        switch (v) {
            case "Confirmed":
                return Theme.GREEN;
            case "Signal":
                return Theme.AMBER;
            case "Control":
                return Theme.BLUE;
            default:
                return Theme.MUTED2;
        }
    }

    private static String logTime(long epochMs) {
        return new java.text.SimpleDateFormat("HH:mm:ss dd MM yyyy").format(new java.util.Date(epochMs));
    }

    /** Gắn renderer + độ rộng cột cho bảng Logger (12 cột bám design): Status/Comment tô màu. */
    private void applyLoggerRenderers(JTable table) {
        if (table.getColumnModel().getColumnCount() < 12) {
            return;
        }
        table.getColumnModel().getColumn(8).setCellRenderer(new ValueColorRenderer(true)); // Status
        table.getColumnModel().getColumn(11).setCellRenderer(new CommentColorRenderer());  // Comment
        // Preferred width vừa nội dung mặc định (tránh cắt "…" ngay ở cỡ gốc): Time/Tool/Query từng chật.
        // # Time Tool Method Host Path Query Params Status Length Resp Comment
        int[] w = {36, 160, 120, 60, 150, 100, 78, 90, 58, 70, 78, 220};
        for (int k = 0; k < w.length && k < table.getColumnModel().getColumnCount(); k++) {
            table.getColumnModel().getColumn(k).setPreferredWidth(w[k]);
        }
    }

    /** Cột Comment Logger: Confirmed xanh · signal cam · còn lại xám; font sans (bám design). */
    private static final class CommentColorRenderer extends javax.swing.table.DefaultTableCellRenderer {
        @Override
        public java.awt.Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                boolean foc, int row, int col) {
            super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            String low = v == null ? "" : v.toString().toLowerCase(Locale.ROOT);
            Color c = low.contains("confirmed") ? Theme.GREEN
                    : (low.contains("signal") ? Theme.AMBER : Theme.MUTED);
            if (!sel) {
                setForeground(c);
            }
            setFont(Theme.SANS);
            return this;
        }
    }

    /** Cột Stat (status) / Δt tô màu: 5xx cam, 2xx xanh; Δt ≥1s xanh (chậm = tín hiệu time). */
    private static final class ValueColorRenderer extends javax.swing.table.DefaultTableCellRenderer {
        private final boolean statusKind;

        ValueColorRenderer(boolean statusKind) {
            this.statusKind = statusKind;
        }

        @Override
        public java.awt.Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                boolean foc, int row, int col) {
            super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            String s = v == null ? "" : v.toString().trim();
            Color c = Theme.MUTED;
            try {
                if (statusKind) {
                    int code = Integer.parseInt(s);
                    c = code >= 500 ? Theme.AMBER : (code >= 200 && code < 400 ? Theme.GREEN : Theme.MUTED);
                } else {
                    c = Double.parseDouble(s) >= 1.0 ? Theme.GREEN : Theme.MUTED;
                }
            } catch (NumberFormatException ignored) {
                // "—" hoặc giá trị không số → màu mặc định
            }
            if (!sel) {
                setForeground(c);
            }
            return this;
        }
    }

    /* NavIcon đã tách sang ui.theme.NavIcon — Burp không render glyph Unicode. */


    private JComponent traceBlock(String phase, String note) {
        if ("GUIDANCE".equals(phase)) {
            return guidanceBlock(note); // chỉ dẫn người dùng → tin nhắn người dùng, nổi bật
        }
        Color c = "FINDING".equals(phase) ? Theme.GREEN : actorColor(phase);
        String actor = actorName(phase);
        if ("FINDING".equals(phase)) {
            Widgets.Card card = new Widgets.Card(8, Widgets.mix(Theme.GREEN, Theme.BG, 0.85), Theme.GREEN);
            card.setLayout(new BorderLayout());
            card.setBorder(Theme.pad(8, 10, 8, 10));
            card.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 60));
            JLabel l = new JLabel(note);
            l.setIcon(new NavIcon(NavIcon.Kind.CHECK, 14, Theme.GREEN));
            l.setForeground(Theme.GREEN);
            l.setFont(Theme.SANS_BOLD);
            card.add(l, BorderLayout.CENTER);
            return card;
        }
        return block(prettyPhase(phase), c, actor, note);
    }

    /** Khối "Your guidance" — chỉ dẫn người dùng chèn giữa chừng, nổi bật như tin nhắn người dùng (accent). */
    private JComponent guidanceBlock(String note) {
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setOpaque(true);
        card.setBackground(Widgets.mix(Theme.ACCENT, Theme.PANEL, 0.86));
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, Theme.ACCENT),
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 1, 1, 1, Theme.ACCENT),
                        Theme.pad(8, 12, 9, 12))));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel h = new JLabel("Your guidance");
        h.setIcon(new NavIcon(NavIcon.Kind.SEND, 13, Theme.ACCENT));
        h.setIconTextGap(6);
        h.setForeground(Theme.ACCENT);
        h.setFont(Theme.SANS_BOLD);
        card.add(headerRow(h, null));
        card.add(Box.createVerticalStrut(4));
        JComponent t = flowText(capitalizeFirst(note), Theme.TEXT);
        t.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.add(t);
        return card;
    }

    /**
     * Mỗi giai đoạn = một khung có thanh ACCENT trái theo actor (LLM xanh dương · Oracle xanh lá ·
     * Auto xám) → tạo nhịp thị giác, dễ phân biệt. Tiêu đề rõ (pha + actor) + câu trả lời (viết hoa chữ đầu).
     */
    private JComponent block(String heading, Color headColor, String actorChip, String body) {
        Color accent = readable(headColor); // tránh màu quá nhạt cho tiêu đề/thanh accent
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setOpaque(true);
        card.setBackground(Theme.PANEL2);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, accent), // thanh accent trái = actor
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 1, 1, 1, Theme.BORDER),
                        Theme.pad(8, 12, 9, 12))));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel h = new JLabel(heading);
        h.setForeground(accent);
        h.setFont(Theme.SANS_BOLD);
        JComponent hr = headerRow(h, actorChip == null ? null : Widgets.pill(actorChip, accent));
        card.add(hr);
        if (body != null && !body.isBlank()) {
            card.add(Box.createVerticalStrut(5));
            JComponent t = flowText(capitalizeFirst(body), Theme.TEXT); // dàn tràn khung + viết hoa chữ đầu
            t.setAlignmentX(Component.LEFT_ALIGNMENT);
            card.add(t);
        }
        return card;
    }

    /**
     * Hàng tiêu đề của card: label (+ pill tùy chọn) căn sát mép trái x=0 — thẳng hàng với body bên dưới.
     * Dùng BoxLayout ngang (không FlowLayout) để tránh khoảng chèn 8px trước phần tử đầu khiến header lệch.
     * Cao đúng bằng nội dung (không để BoxLayout dọc của card kéo giãn).
     */
    private static JComponent headerRow(JComponent label, JComponent pill) {
        // FlowLayout hgap=0 → không chèn khoảng trước phần tử đầu (hết thụt 8px so với body) và luôn cấp
        // Đúng preferred size cho con (không bị BoxLayout bóp làm cắt chữ pill "LLM"→"LL…"). Strut 8px tạo
        // khoảng giữa label và pill.
        JPanel hr = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        hr.setOpaque(false);
        hr.setAlignmentX(Component.LEFT_ALIGNMENT);
        hr.add(label);
        if (pill != null) {
            hr.add(Box.createHorizontalStrut(8));
            hr.add(pill);
        }
        hr.setMaximumSize(new Dimension(Integer.MAX_VALUE, hr.getPreferredSize().height));
        return hr;
    }

    /** Nâng độ tương phản cho màu tiêu đề quá nhạt (MUTED2) → MUTED, để "đỡ bị mờ". */
    private static Color readable(Color c) {
        return c == Theme.MUTED2 ? Theme.MUTED : c;
    }

    /** Viết hoa chữ cái đầu tiên có nghĩa (bỏ qua ký hiệu/khoảng trắng đầu). */
    private static String capitalizeFirst(String s) {
        if (s == null || s.isEmpty()) {
            return s;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isLetter(c)) {
                if (Character.isUpperCase(c)) {
                    return s; // đã hoa
                }
                return s.substring(0, i) + Character.toUpperCase(c) + s.substring(i + 1);
            }
            if (!Character.isWhitespace(c)) {
                return s; // bắt đầu bằng ký hiệu (vd "' AND…") → giữ nguyên
            }
        }
        return s;
    }

    private JComponent findingCard(Finding f) {
        Widgets.Card card = new Widgets.Card(8, Theme.PANEL2, Theme.BORDER);
        card.setLayout(new BorderLayout(10, 0));
        card.setBorder(Theme.pad(10, 12, 10, 12));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 64));
        Color sev = Theme.statusColor(f.severity().name());
        card.add(Widgets.pillFilled(sev(f), sev), BorderLayout.WEST);
        JPanel mid = new JPanel();
        mid.setOpaque(false);
        mid.setLayout(new BoxLayout(mid, BoxLayout.Y_AXIS));
        JLabel title = new JLabel("SQL injection - " + f.technique().findingLabel());
        title.setForeground(Theme.TEXT);
        title.setFont(Theme.SANS_BOLD);
        JLabel meta = new JLabel(f.target().method() + " " + f.target().path()
                + " (" + f.target().paramName() + ")  -  " + f.dbms());
        meta.setForeground(Theme.MUTED);
        meta.setFont(Theme.SANS);
        mid.add(title);
        mid.add(meta);
        // path/param dài không được đẩy card rộng quá khung (gây tràn phải): ghim min-width nhỏ → nhãn tự
        // rút gọn (…) khi hẹp thay vì nong cả cột.
        mid.setMinimumSize(new Dimension(10, mid.getPreferredSize().height));
        card.add(mid, BorderLayout.CENTER);
        JButton view = Widgets.button("View detail", Widgets.Kind.GHOST);
        view.setIcon(new NavIcon(NavIcon.Kind.CHEVRON_RIGHT, 14, Theme.ACCENT));
        view.setHorizontalTextPosition(SwingConstants.LEFT);
        view.setForeground(Theme.ACCENT);
        view.addActionListener(a -> {
            openFinding = f;
            renderDetail();
        });
        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        east.setOpaque(false);
        east.add(Widgets.pill("oracle-confirmed", Theme.GREEN)); // oracle chốt (bám design ảnh 51)
        east.add(view);
        card.add(east, BorderLayout.EAST);
        return card;
    }

    /** Màn chi tiết finding (oracle evidence). */
    private JComponent findingDetailView(Task t, Finding f) {
        JPanel top = new JPanel(new BorderLayout());
        top.setBackground(Theme.PANEL);
        top.setBorder(Theme.pad(10, 16, 8, 16));
        JButton back = Widgets.button("Findings", Widgets.Kind.GHOST);
        back.setIcon(new NavIcon(NavIcon.Kind.CHEVRON_LEFT, 14, Theme.MUTED));
        back.addActionListener(a -> {
            openFinding = null;
            renderDetail();
        });
        top.add(back, BorderLayout.WEST);

        // Điều hướng Finding N of M (prev/next) — bám design (kientruc dòng 281).
        List<Finding> ordered = orderedFindings(t);
        int idx = ordered.indexOf(f);
        if (ordered.size() > 1 && idx >= 0) {
            JPanel nav = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
            nav.setOpaque(false);
            JButton prev = Widgets.button("Prev", Widgets.Kind.GHOST);
            prev.setIcon(new NavIcon(NavIcon.Kind.CHEVRON_LEFT, 14, Theme.MUTED));
            prev.setEnabled(idx > 0);
            prev.addActionListener(a -> {
                openFinding = ordered.get(idx - 1);
                renderDetail();
            });
            JLabel pos = new JLabel("Finding " + (idx + 1) + " of " + ordered.size());
            pos.setForeground(Theme.MUTED);
            pos.setFont(Theme.SANS);
            JButton next = Widgets.button("Next", Widgets.Kind.GHOST);
            next.setIcon(new NavIcon(NavIcon.Kind.CHEVRON_RIGHT, 14, Theme.MUTED));
            next.setHorizontalTextPosition(SwingConstants.LEFT);
            next.setEnabled(idx < ordered.size() - 1);
            next.addActionListener(a -> {
                openFinding = ordered.get(idx + 1);
                renderDetail();
            });
            nav.add(prev);
            nav.add(pos);
            nav.add(next);
            top.add(nav, BorderLayout.EAST);
        }

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBackground(Theme.PANEL);
        content.setBorder(Theme.pad(10, 16, 16, 16));

        JPanel titleRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        titleRow.setOpaque(false);
        titleRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        titleRow.add(Widgets.pillFilled(sev(f), Theme.statusColor(f.severity().name())));
        // Không gắn "blind" cứng: error/union là IN-BAND (không blind). Dùng "<technique>-based" cho đúng.
        // AUTH quy về "boolean-based (authentication bypass)" — xem Technique#findingLabel.
        JLabel h = new JLabel("SQL injection - " + f.technique().findingLabel());
        h.setForeground(Theme.TEXT);
        h.setFont(Theme.H);
        titleRow.add(h);
        titleRow.add(Widgets.pill("Confirmed by oracle", Theme.GREEN));
        content.add(titleRow);
        content.add(Box.createVerticalStrut(6));

        // Dòng meta dài (host/path/param) → WrapText tự xuống dòng theo bề rộng khung, không đẩy tràn phải.
        JComponent meta = flowText("Technique: " + f.technique().findingLabel() + "    DBMS: " + f.dbms()
                + "    Point: " + f.target().location() + "    Target: " + f.target().method() + " "
                + f.target().host() + f.target().path() + " (" + f.target().paramName() + ")", Theme.MUTED);
        meta.setAlignmentX(Component.LEFT_ALIGNMENT);
        content.add(meta);
        content.add(Box.createVerticalStrut(10));

        Widgets.Card ev = new Widgets.Card(8, Theme.PANEL2, Theme.BORDER);
        ev.setLayout(new BoxLayout(ev, BoxLayout.Y_AXIS));
        ev.setBorder(Theme.pad(10, 12, 12, 12));
        ev.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel eh = new JLabel("Oracle evidence - " + f.evidence().reasonCode());
        eh.setIcon(new NavIcon(NavIcon.Kind.CLOCK, 14, Theme.GREEN));
        eh.setForeground(Theme.GREEN);
        eh.setFont(Theme.SANS_BOLD);
        eh.setAlignmentX(Component.LEFT_ALIGNMENT);
        ev.add(eh);
        ev.add(Box.createVerticalStrut(6));
        for (String sig : f.evidence().signals()) {
            // Tín hiệu oracle có thể dài (payload/cú pháp) → WrapText mono tự xuống dòng, không tràn phải.
            WrapText s = new WrapText("- " + sig, Theme.TEXT, Theme.MONO);
            s.setAlignmentX(Component.LEFT_ALIGNMENT);
            ev.add(s);
        }
        // Trực quan hoá oracle theo technique: TIME → bar-chart thời gian, BOOLEAN → so sánh TRUE/FALSE.
        List<com.llm.injection.fuzzer.model.Attempt> confirms = confirmAttempts(t);
        if (f.technique() == com.llm.injection.fuzzer.model.Technique.TIME && !confirms.isEmpty()) {
            long maxMs = 1;
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                maxMs = Math.max(maxMs, at.elapsedMs());
            }
            ev.add(Box.createVerticalStrut(6));
            int n = 1;
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                boolean control = com.llm.injection.fuzzer.model.Attempt.V_CONTROL.equals(at.verdict())
                        || com.llm.injection.fuzzer.model.Attempt.V_BASELINE.equals(at.verdict());
                String lbl = control ? "Control" : "Trial " + (n++);
                Color c = control ? Theme.MUTED2 : Theme.GREEN;
                JComponent bar = Widgets.barRow(lbl, at.elapsedMs() / (double) maxMs,
                        String.format("%.2f s", at.elapsedMs() / 1000.0), c);
                bar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 20));
                bar.setAlignmentX(Component.LEFT_ALIGNMENT);
                ev.add(bar);
            }
        } else if (f.technique() == com.llm.injection.fuzzer.model.Technique.BOOLEAN) {
            com.llm.injection.fuzzer.model.Attempt tru = null;
            com.llm.injection.fuzzer.model.Attempt fls = null;
            // Ưu tiên khớp đúng cặp payload đã chứng minh finding (evidence) — task có thể có nhiều confirm
            // (content + CASE WHEN + các lần fail), lấy attempt cuối dễ vớ nhầm cặp khác (hiển thị sai byte).
            String tp = evidenceValue(f, "true_payload=");
            String fp = evidenceValue(f, "false_payload=");
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                if (tp != null && tp.equals(at.payload()) && tru == null) {
                    tru = at;
                } else if (fp != null && fp.equals(at.payload()) && fls == null) {
                    fls = at;
                }
            }
            // Fallback (không khớp được payload): cặp TRUE/FALSE cuối theo verdict.
            if (tru == null || fls == null) {
                tru = null;
                fls = null;
                for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                    if (com.llm.injection.fuzzer.model.Attempt.V_CONTROL.equals(at.verdict())
                            || com.llm.injection.fuzzer.model.Attempt.V_BASELINE.equals(at.verdict())) {
                        fls = at;
                    } else {
                        tru = at;
                    }
                }
            }
            if (tru != null && fls != null) {
                ev.add(Box.createVerticalStrut(6));
                ev.add(diffRow("TRUE  condition", tru, Theme.GREEN));
                ev.add(diffRow("FALSE condition", fls, Theme.MUTED)); // MUTED (sáng) thay MUTED2 — dòng bằng chứng, cần đọc rõ
                int dLen = Math.abs(tru.length() - fls.length());
                JLabel delta = new JLabel("delta length " + dLen + " bytes"
                        + (tru.status() != fls.status() ? " | status " + fls.status() + " -> " + tru.status() : "")
                        + " - responses differ on the injected condition");
                delta.setForeground(Theme.TEXT);
                delta.setFont(Theme.SANS);
                delta.setAlignmentX(Component.LEFT_ALIGNMENT);
                ev.add(Box.createVerticalStrut(4));
                ev.add(delta);
            }
        }
        content.add(ev);
        content.add(Box.createVerticalStrut(10));

        JLabel pl = new JLabel("Payload");
        pl.setForeground(Theme.MUTED);
        pl.setAlignmentX(Component.LEFT_ALIGNMENT);
        content.add(pl);
        JTextArea payload = new JTextArea(f.payload().rendered());
        payload.setEditable(false);
        payload.setLineWrap(true);       // payload dài → xuống dòng trong khung, không đẩy tràn phải
        payload.setWrapStyleWord(false); // payload là mã → ngắt theo ký tự, không theo từ
        payload.setBackground(Theme.BG);
        payload.setForeground(Theme.TEXT);
        payload.setFont(Theme.MONO);
        payload.setBorder(Theme.pad(6, 8, 6, 8));
        payload.setAlignmentX(Component.LEFT_ALIGNMENT);
        payload.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));
        content.add(payload);
        content.add(Box.createVerticalStrut(10));

        // Confirming request/response: kỹ thuật vi sai (boolean/auth/time) hiện cả cặp (TRUE/FALSE hoặc
        // delay/control) để thấy đúng bằng chứng vi sai; còn lại hiện 1 request proof.
        for (Object[] panel : confirmingPanels(t, f)) {
            String label = (String) panel[0];
            com.llm.injection.fuzzer.model.Attempt at = (com.llm.injection.fuzzer.model.Attempt) panel[1];
            if (at != null && (!at.requestText().isEmpty() || !at.responseText().isEmpty())) {
                content.add(confirmReqRespPanel(t, label, at));
                content.add(Box.createVerticalStrut(10));
            }
        }

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        actions.setOpaque(false);
        actions.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton exp = Widgets.button("Export finding", Widgets.Kind.FLAT);
        exp.setToolTipText("Export only this finding");
        exp.addActionListener(a -> writeReport(List.of(f), "finding.json"));
        actions.add(exp);
        if (onReportIssue != null) {
            JButton rep = Widgets.button("Report to Burp issues", Widgets.Kind.ACCENT);
            rep.addActionListener(a -> {
                onReportIssue.accept(f);
                Dialogs.message(root, "Reported", "Reported to Target → Issues.", Dialogs.Kind.SUCCESS);
            });
            actions.add(rep);
        }
        content.add(actions);

        // scrollableTop → content bám bề rộng viewport (WrapText/JTextArea wrap đúng khung); khóa cuộn
        // ngang để không tràn/lệch sang phải (bug "không nhìn hết kết quả").
        JScrollPane scroll = new JScrollPane(scrollableTop(content));
        scroll.setBorder(null);
        scroll.getViewport().setBackground(Theme.PANEL);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        JPanel view = new JPanel(new BorderLayout());
        view.setBackground(Theme.PANEL);
        view.add(top, BorderLayout.NORTH);
        view.add(scroll, BorderLayout.CENTER);
        return view;
    }

    /** Các attempt phase CONFIRM của task (oracle đối chứng). */
    /** Đọc giá trị evidence theo prefix (vd "true_payload=") từ signals của finding; null nếu không có. */
    private static String evidenceValue(Finding f, String prefix) {
        for (String sig : f.evidence().signals()) {
            if (sig.startsWith(prefix)) {
                return sig.substring(prefix.length());
            }
        }
        return null;
    }

    private List<com.llm.injection.fuzzer.model.Attempt> confirmAttempts(Task t) {
        List<com.llm.injection.fuzzer.model.Attempt> out = new ArrayList<>();
        TaskRuntime rt = runtimes.get(t.id());
        if (rt != null) {
            for (com.llm.injection.fuzzer.model.Attempt at : rt.attempts) {
                if ("CONFIRM".equals(at.phase())) {
                    out.add(at);
                }
            }
        }
        return out;
    }

    /**
     * Các request xác nhận cần hiển thị ở chi tiết finding: với kỹ thuật vi sai (boolean/auth → cặp TRUE/FALSE;
     * time → delay/control) hiện cả cặp để thấy đúng bằng chứng vi sai (không chỉ 1 request). Còn lại (error/
     * union/inline/oob) hiện 1 request proof. Trả list [nhãn, attempt].
     */
    private List<Object[]> confirmingPanels(Task t, Finding f) {
        List<com.llm.injection.fuzzer.model.Attempt> confirms = confirmAttempts(t);
        List<Object[]> out = new ArrayList<>();
        com.llm.injection.fuzzer.model.Technique tech = f.technique();
        if (tech == com.llm.injection.fuzzer.model.Technique.BOOLEAN
                || tech == com.llm.injection.fuzzer.model.Technique.AUTH) {
            String tp = evidenceValue(f, "true_payload=");
            String fp = evidenceValue(f, "false_payload=");
            com.llm.injection.fuzzer.model.Attempt tru = null;
            com.llm.injection.fuzzer.model.Attempt fls = null;
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                if (tp != null && tp.equals(at.payload()) && tru == null) {
                    tru = at;
                } else if (fp != null && fp.equals(at.payload()) && fls == null) {
                    fls = at;
                }
            }
            if (tru == null || fls == null) { // fallback theo verdict
                tru = null;
                fls = null;
                for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                    if (com.llm.injection.fuzzer.model.Attempt.V_CONTROL.equals(at.verdict())
                            || com.llm.injection.fuzzer.model.Attempt.V_BASELINE.equals(at.verdict())) {
                        fls = at;
                    } else {
                        tru = at;
                    }
                }
            }
            if (tru != null) {
                out.add(new Object[] {"TRUE condition", tru});
            }
            if (fls != null) {
                out.add(new Object[] {"FALSE condition", fls});
            }
        } else if (tech == com.llm.injection.fuzzer.model.Technique.TIME
                || tech == com.llm.injection.fuzzer.model.Technique.STACKED) {
            com.llm.injection.fuzzer.model.Attempt delay = null;
            com.llm.injection.fuzzer.model.Attempt control = null;
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                if (com.llm.injection.fuzzer.model.Attempt.V_CONTROL.equals(at.verdict())
                        || com.llm.injection.fuzzer.model.Attempt.V_BASELINE.equals(at.verdict())) {
                    control = at;
                } else {
                    delay = at;
                }
            }
            if (delay != null) {
                out.add(new Object[] {"Delayed (injected)", delay});
            }
            if (control != null) {
                out.add(new Object[] {"Control (no delay)", control});
            }
        } else if (tech == com.llm.injection.fuzzer.model.Technique.UNION
                || tech == com.llm.injection.fuzzer.model.Technique.INLINE
                || tech == com.llm.injection.fuzzer.model.Technique.ERROR) {
            // Marker/signature family cũng là vi sai → hiện cặp trigger (marker/lỗi chiếu ra) + control
            // (marker vắng / clean), như boolean/time; trước đây rơi vào else chỉ hiện 1 request.
            com.llm.injection.fuzzer.model.Attempt injected = null;
            com.llm.injection.fuzzer.model.Attempt control = null;
            for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
                if (com.llm.injection.fuzzer.model.Attempt.V_CONTROL.equals(at.verdict())
                        || com.llm.injection.fuzzer.model.Attempt.V_BASELINE.equals(at.verdict())) {
                    control = at;
                } else {
                    injected = at;
                }
            }
            boolean err = tech == com.llm.injection.fuzzer.model.Technique.ERROR;
            if (injected != null) {
                out.add(new Object[] {err ? "Error (injected)" : "Marker projected", injected});
            }
            if (control != null) {
                out.add(new Object[] {err ? "Control (clean)" : "Control (no marker)", control});
            }
        }
        if (out.isEmpty()) {
            com.llm.injection.fuzzer.model.Attempt one = confirmingAttempt(t);
            if (one != null) {
                out.add(new Object[] {"Confirming request", one});
            }
        }
        return out;
    }

    /** Attempt đại diện để hiển thị Request/Response: ưu tiên Confirmed, rồi CONFIRM cuối, rồi attempt cuối. */
    private com.llm.injection.fuzzer.model.Attempt confirmingAttempt(Task t) {
        List<com.llm.injection.fuzzer.model.Attempt> confirms = confirmAttempts(t);
        com.llm.injection.fuzzer.model.Attempt pick = null;
        for (com.llm.injection.fuzzer.model.Attempt at : confirms) {
            if (com.llm.injection.fuzzer.model.Attempt.V_CONFIRMED.equals(at.verdict())) {
                pick = at;
            }
        }
        if (pick == null && !confirms.isEmpty()) {
            pick = confirms.get(confirms.size() - 1);
        }
        if (pick == null) {
            TaskRuntime rt = runtimes.get(t.id());
            if (rt != null && !rt.attempts.isEmpty()) {
                pick = rt.attempts.get(rt.attempts.size() - 1);
            }
        }
        return pick;
    }

    /** Một dòng so sánh boolean: nhãn + status/length của một attempt (tô màu theo vai TRUE/FALSE). */
    private JComponent diffRow(String label, com.llm.injection.fuzzer.model.Attempt at, Color c) {
        JLabel l = new JLabel("- " + label + "   ->   HTTP "
                + (at.status() == 0 ? "-" : at.status()) + " | " + at.length() + " bytes");
        l.setForeground(c);
        l.setFont(Theme.MONO);
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        return l;
    }

    /** Panel Request|Response (tab) cho một attempt, kèm Expand + Send to Repeater. {@code label} = vai (vd TRUE/FALSE). */
    private JComponent confirmReqRespPanel(Task t, String label, com.llm.injection.fuzzer.model.Attempt at) {
        JComponent cardPane;
        JPanel rrLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        rrLeft.setOpaque(false);
        // Prefix task id (vd "t-3 #102") vì seq chỉ duy nhất trong một task → tránh nhầm khi so finding khác task.
        rrLeft.add(small(label + "  " + t.id() + " #" + at.seq(), Theme.MUTED2));
        if (nativeEditors()) {
            // LAZY: không tạo/nạp editor Burp lúc dựng (Burp vẽ highlight/Inspector = nặng mỗi lần chuyển
            // sang task có Confirm). Hiện nút "View" trước; chỉ tạo + nạp editor khi người dùng bấm.
            String ckey = editKey(t, "CONF" + at.seq()); // key riêng theo request → cặp TRUE/FALSE không đè editor nhau
            JPanel holder = new JPanel(new BorderLayout());
            // Nền PANEL2 (không để lộ void đen BG) khi chưa nạp editor → placeholder đọc rõ như 1 card "bấm để xem".
            holder.setOpaque(true);
            holder.setBackground(Theme.PANEL2);
            JButton reveal = Widgets.button("View request / response", Widgets.Kind.FLAT);
            reveal.setIcon(new NavIcon(NavIcon.Kind.EXPAND, 14, Theme.MUTED));
            reveal.setAlignmentX(Component.CENTER_ALIGNMENT);
            JLabel hint = small("Loads the native Burp editor on demand (kept light until you open it).",
                    Theme.MUTED2);
            hint.setAlignmentX(Component.CENTER_ALIGNMENT);
            JPanel stack = new JPanel();
            stack.setLayout(new BoxLayout(stack, BoxLayout.Y_AXIS));
            stack.setOpaque(false);
            stack.add(reveal);
            stack.add(Box.createVerticalStrut(8));
            stack.add(hint);
            JPanel revWrap = new JPanel(new java.awt.GridBagLayout());
            revWrap.setOpaque(false);
            revWrap.add(stack);
            holder.add(revWrap, BorderLayout.CENTER);
            reveal.addActionListener(a -> {
                holder.removeAll();
                holder.setOpaque(false); // editor Burp tự vẽ nền → bỏ nền placeholder
                holder.add(nativeReqRespSplitFor(ckey), BorderLayout.CENTER); // tạo editor Burp khi cần
                showInEditorsFor(ckey, t, at);
                holder.revalidate();
                holder.repaint();
            });
            cardPane = holder;
        } else {
            JTextArea reqArea = monoArea();
            JTextArea respArea = monoArea();
            reqArea.setText(at.requestText());
            reqArea.setCaretPosition(0);
            respArea.setText(at.responseText());
            respArea.setCaretPosition(0);
            JScrollPane reqSc = bgScroll(reqArea);
            JScrollPane respSc = bgScroll(respArea);
            JPanel cards = new JPanel(new java.awt.CardLayout());
            cards.setOpaque(false);
            cards.add(reqSc, "req");
            cards.add(respSc, "resp");
            java.awt.CardLayout cl = (java.awt.CardLayout) cards.getLayout();
            JButton tabReq = new JButton("Request");
            JButton tabResp = new JButton("Response");
            boolean[] showReq = {true};
            Runnable styleTabs = () -> {
                reqRespTab(tabReq, showReq[0]);
                reqRespTab(tabResp, !showReq[0]);
                cl.show(cards, showReq[0] ? "req" : "resp");
            };
            tabReq.addActionListener(a -> {
                showReq[0] = true;
                styleTabs.run();
            });
            tabResp.addActionListener(a -> {
                showReq[0] = false;
                styleTabs.run();
            });
            styleTabs.run();
            rrLeft.add(tabReq);
            rrLeft.add(tabResp);
            cardPane = cards;
        }
        JPanel rrRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        rrRight.setOpaque(false);
        JButton expand = Widgets.button("Expand", Widgets.Kind.FLAT);
        expand.setIcon(new NavIcon(NavIcon.Kind.EXPAND, 14, Theme.TEXT));
        expand.addActionListener(a -> showReqRespDialog(at));
        rrRight.add(expand);
        if (sendToRepeater != null) {
            JButton toRep = Widgets.button("Send to Repeater", Widgets.Kind.FLAT);
            toRep.addActionListener(a -> doSendToRepeater(t, at));
            rrRight.add(toRep);
        }
        JPanel rrHead = new JPanel(new BorderLayout());
        rrHead.setBackground(Theme.PANEL);
        rrHead.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Theme.pad(4, 8, 4, 8)));
        rrHead.add(rrLeft, BorderLayout.WEST);
        rrHead.add(rrRight, BorderLayout.EAST);
        JPanel rsp = new JPanel(new BorderLayout());
        rsp.setBackground(Theme.BG);
        rsp.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        rsp.add(rrHead, BorderLayout.NORTH);
        rsp.add(cardPane, BorderLayout.CENTER);
        rsp.setAlignmentX(Component.LEFT_ALIGNMENT);
        int h = nativeEditors() ? 340 : 220; // editor gốc có thanh Pretty/Raw/Hex → cần cao hơn
        rsp.setPreferredSize(new Dimension(10, h));
        // Editor Burp gốc có minimum-width lớn; nếu để lan ra, cột nội dung phình quá viewport → tràn phải.
        // Ghim min-width nhỏ: BorderLayout vẫn cho editor đầy bề rộng khung (editor tự cuộn ngang bên trong).
        rsp.setMinimumSize(new Dimension(10, h));
        rsp.setMaximumSize(new Dimension(Integer.MAX_VALUE, h + 40));
        return rsp;
    }

    private void refreshMemory() {
        if (memoryPanel != null) {
            memoryPanel.refresh();
        }
    }

    // ---------------- Logger (per-task tab) ----------------

    private JComponent loggerBody() {
        Task t = selectedTask();
        TaskRuntime rt = t == null ? null : runtimes.get(t.id());
        List<com.llm.injection.fuzzer.model.Attempt> list = new ArrayList<>(
                rt == null ? List.of() : rt.attempts);
        DefaultTableModel m = roModel(new Object[] {
                "#", "Time", "Tool", "Method", "Host", "Path", "Query", "Params",
                "Status", "Length", "Resp (ms)", "Comment"});
        for (com.llm.injection.fuzzer.model.Attempt at : list) {
            String[] rl = requestLine(at.requestText()); // {method, path, query} từ request thật đã gửi
            String method = rl[0].isEmpty() ? at.method() : rl[0];
            String path = rl[1].isEmpty() ? (t == null ? "" : t.target().path()) : rl[1];
            String query = rl[2];
            m.addRow(new Object[] {at.seq(), logTime(at.epochMs()), "LLM Inj Fuzzer", method,
                    t == null ? "" : t.target().host(), path, query.isEmpty() ? "-" : query,
                    at.param(), at.status() == 0 ? "-" : at.status(),
                    at.length() < 0 ? "-" : at.length(), at.elapsedMs(),
                    at.phase().toLowerCase(Locale.ROOT) + ": " + at.verdict()});
        }
        // Bảng lấp đầy viewport khi cột hẹp hơn khung (cột cuối Comment giãn ra → không còn ô trống thừa
        // bên phải), nhưng vẫn cuộn ngang khi 12 cột vượt khung (bám Burp log). Mẹo: tracksViewportWidth
        // tùy theo preferred so với khung + AUTO_RESIZE_LAST_COLUMN giãn cột cuối khi dư.
        JTable table = new JTable(m) {
            @Override
            public boolean getScrollableTracksViewportWidth() {
                return getParent() != null && getPreferredSize().width < getParent().getWidth();
            }
        };
        Theme.styleTable(table);
        table.setFont(Theme.MONO); // body monospace (bám design Logger)
        table.setRowHeight(Math.max(20, table.getRowHeight()));
        // Dư khung → giãn đều mọi cột theo tỉ lệ (không dồn hết vào Comment → bố cục cân, không "lệch").
        table.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        applyLoggerRenderers(table);
        javax.swing.table.TableRowSorter<DefaultTableModel> sorter =
                new javax.swing.table.TableRowSorter<>(m);
        table.setRowSorter(sorter);
        JScrollPane tsp = new JScrollPane(table);
        tsp.setBorder(null);
        tsp.setBackground(Theme.PANEL);
        tsp.getViewport().setBackground(Theme.PANEL);

        // Toolbar: Filter + Method/Status pill + Send-to-Repeater + N rows (mockup Logger).
        JPanel bar = new JPanel(new BorderLayout(8, 0));
        bar.setBackground(Theme.PANEL);
        bar.setBorder(Theme.pad(6, 16, 6, 16));
        JTextField filter = new JTextField();
        field(filter);
        filter.putClientProperty("JTextField.placeholderText", "Filter");
        filter.putClientProperty("FlatLaf.style", "placeholderForeground: #8C9199");
        filter.setPreferredSize(new Dimension(200, 28));
        JPanel barLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        barLeft.setOpaque(false);
        barLeft.add(filter);
        barLeft.add(small("Method", Theme.MUTED));
        barLeft.add(Widgets.pill("All", Theme.MUTED2));
        barLeft.add(small("Status", Theme.MUTED));
        barLeft.add(Widgets.pill("All", Theme.MUTED2));
        JPanel barRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        barRight.setOpaque(false);
        final com.llm.injection.fuzzer.model.Attempt[] selL = {null};
        if (sendToRepeater != null) {
            JButton toRep = Widgets.button("Send to Repeater", Widgets.Kind.FLAT);
            toRep.addActionListener(a -> doSendToRepeater(t, selL[0]));
            barRight.add(toRep);
        }
        barRight.add(small(list.size() + " rows", Theme.MUTED2));
        bar.add(barLeft, BorderLayout.CENTER);
        bar.add(barRight, BorderLayout.EAST);
        filter.getDocument().addDocumentListener(simple(() -> {
            String q = filter.getText().trim();
            sorter.setRowFilter(q.isEmpty() ? null
                    : javax.swing.RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(q)));
        }));

        // Vùng Request/Response: editor Burp gốc (Pretty/Raw/Hex/Inspector) nếu có UserInterface,
        // else JTextArea (headless/test). Dùng updater chung để listener chọn-row nạp dữ liệu.
        final JPanel holder = new JPanel(new BorderLayout());
        holder.setBackground(Theme.PANEL);
        holder.setOpaque(true);
        holder.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));

        JPanel emptyLogger = new JPanel();
        emptyLogger.setLayout(new BoxLayout(emptyLogger, BoxLayout.Y_AXIS));
        emptyLogger.setOpaque(false);
        emptyLogger.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel ic = new JLabel(new NavIcon(NavIcon.Kind.EXPAND, 22, Theme.MUTED2));
        ic.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel e1 = new JLabel("Select a row to view request / response");
        e1.setFont(Theme.SANS_BOLD);
        e1.setForeground(Theme.MUTED);
        e1.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel e2 = new JLabel("Click any attempt in the table above to inspect details.");
        e2.setFont(Theme.SANS.deriveFont(12f));
        e2.setForeground(Theme.MUTED2);
        e2.setAlignmentX(Component.CENTER_ALIGNMENT);

        emptyLogger.add(Box.createVerticalGlue());
        emptyLogger.add(ic);
        emptyLogger.add(Box.createVerticalStrut(8));
        emptyLogger.add(e1);
        emptyLogger.add(Box.createVerticalStrut(4));
        emptyLogger.add(e2);
        emptyLogger.add(Box.createVerticalGlue());

        holder.add(emptyLogger, BorderLayout.CENTER);

        final JComponent rsp = holder;
        final java.util.function.Consumer<com.llm.injection.fuzzer.model.Attempt> showRow;
        if (nativeEditors()) {
            // LAZY: editor Burp chỉ tạo khi bấm 1 dòng (không tạo/vẽ lúc mở Logger).
            String lkey = editKey(t, "LOG");
            boolean[] built = {false};
            showRow = at -> {
                if (!built[0]) {
                    holder.removeAll();
                    holder.add(nativeReqRespSplitFor(lkey), BorderLayout.CENTER);
                    built[0] = true;
                    holder.revalidate();
                    holder.repaint();
                }
                showInEditorsFor(lkey, t, at);
            };
        } else {
            JTextArea reqResp = new JTextArea();
            reqResp.setEditable(false);
            reqResp.setBackground(Theme.PANEL);
            reqResp.setForeground(Theme.TEXT);
            reqResp.setFont(Theme.MONO);
            reqResp.setBorder(Theme.pad(6, 8, 6, 8));
            JScrollPane sc = new JScrollPane(reqResp);
            sc.setBorder(null);
            sc.setBackground(Theme.PANEL);
            sc.getViewport().setBackground(Theme.PANEL);
            boolean[] built = {false};
            showRow = at -> {
                if (!built[0]) {
                    holder.removeAll();
                    holder.add(sc, BorderLayout.CENTER);
                    built[0] = true;
                    holder.revalidate();
                    holder.repaint();
                }
                reqResp.setText("--- REQUEST ---\n" + at.requestText() + "\n\n--- RESPONSE ---\n"
                        + at.responseText());
                reqResp.setCaretPosition(0);
            };
        }
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) {
                return;
            }
            int r = table.getSelectedRow();
            if (r >= 0) {
                int mi = table.convertRowIndexToModel(r);
                if (mi >= 0 && mi < list.size()) {
                    com.llm.injection.fuzzer.model.Attempt at = list.get(mi);
                    selL[0] = at;
                    selectedAttemptSeq = at.seq(); // nhớ để giữ qua rebuild real-time
                    showRow.accept(at);
                }
            }
        });
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tsp, rsp);
        split.setBackground(Theme.PANEL);
        split.setOpaque(true);
        split.setDividerLocation(260);
        split.setResizeWeight(0.5);
        split.setBorder(null);

        // Real-time: nếu người dùng đã chọn 1 dòng → khôi phục chọn qua rebuild (nạp lại editor đã tạo).
        // Nếu chưa chọn → không tự chọn (tránh tạo/vẽ editor Burp lúc mở Logger), chỉ cuộn bảng xuống dòng
        // mới nhất để vẫn "theo dõi" request mới real-time.
        int selModel = -1;
        if (selectedAttemptSeq >= 0) {
            for (int k = 0; k < list.size(); k++) {
                if (list.get(k).seq() == selectedAttemptSeq) {
                    selModel = k;
                    break;
                }
            }
        }
        if (selModel >= 0) {
            int vr = table.convertRowIndexToView(selModel);
            if (vr >= 0) {
                table.setRowSelectionInterval(vr, vr); // → listener nạp editor (đã tạo từ lần bấm trước)
                table.scrollRectToVisible(table.getCellRect(vr, 0, true));
            }
        } else if (!list.isEmpty()) {
            int vrLast = table.convertRowIndexToView(list.size() - 1);
            if (vrLast >= 0) {
                table.scrollRectToVisible(table.getCellRect(vrLast, 0, true)); // chỉ cuộn, không chọn
            }
        }

        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(Theme.PANEL);
        panel.add(bar, BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    // ---------------- Memory card ----------------

    // ---------------- Settings card ----------------

    // ---------------- Events ----------------

    private void onEvent(TaskEvent e) {
        TaskRuntime rt = runtimes.computeIfAbsent(e.taskId(), k -> new TaskRuntime());
        if (e instanceof com.llm.injection.fuzzer.core.event.StepEvent) {
            com.llm.injection.fuzzer.core.event.StepEvent s =
                    (com.llm.injection.fuzzer.core.event.StepEvent) e;
            rt.steps.add(new String[] {s.phase(), s.title()}); // rail sinh dần: mỗi bước thực thi 1 dòng
            // Mốc bước lùi về trước các thought cùng pha vừa emit (phaseNote ở đầu vòng emit trước emitStep) →
            // mô tả pha + req/resp của chính nó về cùng 1 bước. Nếu không, phaseNote rơi vào bước trước còn
            // req/resp rơi vào bước sau → chọn bước thấy mô tả nhưng mất kết quả (và ngược lại).
            int floor = rt.stepStarts.isEmpty() ? 0 : rt.stepStarts.get(rt.stepStarts.size() - 1);
            rt.stepStarts.add(stepStartIndex(rt.timeline, floor, s.phase()));
        } else if (e instanceof PhaseChangedEvent) {
            PhaseChangedEvent p = (PhaseChangedEvent) e;
            if (p.index() >= 0) {
                rt.phaseIndex = p.index(); // GUIDANCE (index=-1) không phải pha → không đổi tiến trình
            }
            String[] tr = {p.phase(), p.note()};
            rt.trace.add(tr);
            rt.timeline.add(tr); // suy nghĩ vào dòng thời gian (đúng thứ tự)
        } else if (e instanceof FindingRecordedEvent) {
            String[] tr = {"FINDING",
                    ((FindingRecordedEvent) e).finding().technique().findingLabel() + " confirmed by oracle"};
            rt.trace.add(tr);
            rt.timeline.add(tr);
        } else if (e instanceof TokenUsageEvent) {
            rt.tokens = ((TokenUsageEvent) e).totalTokens();
        } else if (e instanceof com.llm.injection.fuzzer.core.event.AttemptRecordedEvent) {
            com.llm.injection.fuzzer.model.Attempt at =
                    ((com.llm.injection.fuzzer.core.event.AttemptRecordedEvent) e).attempt();
            rt.attempts.add(at);
            rt.timeline.add(at); // request/response vào dòng thời gian ngay sau suy nghĩ sinh ra nó
        } else if (e instanceof com.llm.injection.fuzzer.core.event.TaskProgressEvent) {
            com.llm.injection.fuzzer.core.event.TaskProgressEvent p =
                    (com.llm.injection.fuzzer.core.event.TaskProgressEvent) e;
            rt.requests = p.requests();
            rt.tokens = p.tokens();
            rt.elapsedMs = p.elapsedMs();
            // Re-neo mốc stopwatch theo elapsed chuẩn (active-only) của controller mỗi event → đồng hồ live chỉ
            // Nội suy tiến từ mẫu chuẩn gần nhất (started = now − elapsed), không để wall-clock trôi lệch khỏi
            // active-time rồi bị max()/event ghi đè giật tiến-lùi khi switch task song song. Pause/terminal không
            // gửi progress event nên không re-neo nhầm; liveElapsed() tự xử nhánh inactive/kết-thúc.
            if (rt.elapsedMs > 0) {
                rt.startedAtMs = System.currentTimeMillis() - rt.elapsedMs;
                rt.clockFrozen = false;
            }
            if (p.requestsMax() > 0) {
                rt.requestsMax = p.requestsMax();
            }
            if (p.tokensMax() > 0) {
                rt.tokensMax = p.tokensMax();
            }
        } else if (e instanceof com.llm.injection.fuzzer.core.event.TaskStateChangedEvent) {
            com.llm.injection.fuzzer.core.event.TaskStateChangedEvent s =
                    (com.llm.injection.fuzzer.core.event.TaskStateChangedEvent) e;
            if (s.note() != null && !s.note().isEmpty()) {
                rt.stopReason = s.note();
            }
            if ("RUNNING".equals(s.state()) && rt.startedAtMs == 0) {
                rt.startedAtMs = System.currentTimeMillis(); // neo lần đầu; resume do liveElapsed tự re-neo (clockFrozen)
            }
            if (s.state().equals("FAILED")) {
                rt.trace.add(new String[] {"ERROR", s.note()});
            }
            pendingApproval.remove(e.taskId()); // task kết thúc → bỏ banner duyệt
            if ("COMPLETED".equals(s.state()) || "FAILED".equals(s.state())
                    || "STOPPED".equals(s.state())) {
                rt.finishing = false;
                if (e.taskId().equals(selectedTaskId)) {
                    selectedRailKey = null; // hiện lại toàn luồng khi task xong
                }
            }
        } else if (e instanceof com.llm.injection.fuzzer.core.event.ApprovalRequestedEvent) {
            pendingApproval.put(e.taskId(),
                    (com.llm.injection.fuzzer.core.event.ApprovalRequestedEvent) e);
        }
        scheduleRender(); // model đã cập nhật → gộp, vẽ 1 lần sau ~120ms (không vẽ ngay mỗi event)
    }

    // ---------------- Shared helpers ----------------

    private Task selectedTask() {
        if (selectedTaskId == null) {
            return null;
        }
        return taskManager.get(selectedTaskId).orElse(null);
    }

    private void publishState(Task t, com.llm.injection.fuzzer.model.TaskState s, String note) {
        t.setState(s);
        if (bus != null) {
            bus.publish(new com.llm.injection.fuzzer.core.event.TaskStateChangedEvent(
                    t.id(), s.name(), note));
        }
    }

    // Thông báo Finish — tách hằng để TEST khẳng định wording không gây hiểu nhầm "chờ hết bước": Finish
    // dừng ngay, ngắt luôn model-call đang bay, không đợi hết bước hiện tại.
    static final String FINISH_CONFIRM =
            "Finish this task now?\nIt stops as soon as possible (a pending model call is interrupted) "
                    + "and a report is exported for what has been scanned.";
    static final String FINISH_NOTICE =
            "Finishing - stopping now; a report will be exported for what has been scanned.";

    /** Finish task: xác nhận + banner (controller chỉ dừng ở ranh giới pha — không im lặng). */
    private void doFinishTask(Task t) {
        TaskRuntime rt = runtimes.computeIfAbsent(t.id(), k -> new TaskRuntime());
        if (rt.finishing) {
            Dialogs.message(root, "Finish task",
                    "Finish already requested - the task is stopping now.",
                    Dialogs.Kind.INFO);
            return;
        }
        if (controls == null || controls.get(t.id()) == null) {
            Dialogs.message(root, "Finish task",
                    "Cannot finish: this task is not attached to a running controller.",
                    Dialogs.Kind.WARNING);
            return;
        }
        if (!Dialogs.confirm(root, "Finish task", FINISH_CONFIRM, "Finish", "Cancel", Dialogs.Kind.WARNING)) {
            return;
        }
        rt.finishing = true;
        controls.stop(t.id()); // ngắt luồng + hủy request đang bay → dừng ngay, không chờ hết pha
        progressNotice = FINISH_NOTICE;
        renderDetail();
    }

    private void doSendToRepeater(Task t, com.llm.injection.fuzzer.model.Attempt at) {
        if (sendToRepeater == null || t == null || at == null) {
            return;
        }
        String raw = at.requestText();
        if (raw == null || !raw.matches("(?s)^[A-Z]+ .*")) {
            Dialogs.message(root, "Send to Repeater",
                    "Only raw requests (Probe attempts) can be sent. This row is a synthetic request.",
                    Dialogs.Kind.INFO);
            return;
        }
        sendToRepeater.accept(t.target().host(), raw);
    }

    private void doSendToIntruder(Task t, com.llm.injection.fuzzer.model.Attempt at) {
        if (sendToIntruder == null || t == null || at == null) {
            return;
        }
        String raw = at.requestText();
        if (raw == null || !raw.matches("(?s)^[A-Z]+ .*")) {
            Dialogs.message(root, "Send to Intruder",
                    "Only raw requests (Probe attempts) can be sent. This row is a synthetic request.",
                    Dialogs.Kind.INFO);
            return;
        }
        sendToIntruder.accept(t.target().host(), raw);
    }

    private void exportFindings(Task t) {
        // Luôn xuất báo cáo — kể cả 0 finding (kết luận "không có lỗ hổng" + đã test gì), không chỉ khi có bug.
        TaskRuntime rt = runtimes.get(t.id());
        java.util.Map<String, String> meta = new java.util.LinkedHashMap<>();
        com.llm.injection.fuzzer.model.ParamTarget tg = t.target();
        meta.put("Target", tg.method() + " " + tg.host() + tg.path() + "  [param=" + tg.paramName() + "]");
        if (!t.source().isEmpty()) {
            meta.put("Source", t.source());
        }
        meta.put("Prompt", t.prompt());
        String stop = rt != null && rt.stopReason != null ? rt.stopReason : "";
        meta.put("Status", t.state().name().toLowerCase(Locale.ROOT)
                + (stop.isEmpty() ? "" : " | " + prettyStop(stop)));
        if (rt != null) {
            meta.put("Requests", rt.requests + "/" + effMaxRequests(rt));
            meta.put("Tokens", fmtK(rt.tokens) + "/" + fmtK(effMaxTokens(rt)));
            meta.put("Time", fmtTime(rt.elapsedMs));
        }
        meta.put("Findings confirmed", Integer.toString(t.findings().size()));
        writeReport(new ArrayList<>(t.findings()), "llm-injection-fuzzer-report.html", meta);
    }

    /** Báo cáo tổng hợp mọi task: gom finding + bảng tổng quan per-task (target/status/số finding). */
    private void exportAllTasks() {
        List<Task> all = taskManager.list();
        if (all.isEmpty()) {
            Dialogs.message(root, "Export all", "No tasks to export.", Dialogs.Kind.INFO);
            return;
        }
        List<Finding> findings = new ArrayList<>();
        int withFindings = 0;
        for (Task t : all) {
            findings.addAll(t.findings());
            if (!t.findings().isEmpty()) {
                withFindings++;
            }
        }
        java.util.Map<String, String> meta = new java.util.LinkedHashMap<>();
        meta.put("Scope", "All tasks (consolidated)");
        meta.put("Tasks", Integer.toString(all.size()));
        meta.put("Tasks with findings", Integer.toString(withFindings));
        meta.put("Total findings", Integer.toString(findings.size()));
        // Bảng tổng quan per-task: id → target · trạng thái · số finding (đọc nhanh từng task trong 1 báo cáo).
        for (Task t : all) {
            TaskRuntime rt = runtimes.get(t.id());
            com.llm.injection.fuzzer.model.ParamTarget tg = t.target();
            String stop = rt != null && rt.stopReason != null ? rt.stopReason : "";
            String verdict = t.findings().isEmpty() ? "no finding" : t.findings().size() + " finding(s)";
            meta.put(t.id(), tg.method() + " " + tg.host() + tg.path() + " [" + tg.paramName() + "] | "
                    + t.state().name().toLowerCase(Locale.ROOT)
                    + (stop.isEmpty() ? "" : " (" + prettyStop(stop) + ")") + " | " + verdict);
        }
        writeReport(findings, "llm-injection-fuzzer-all-tasks-report.html", meta);
    }

    private void writeReport(List<Finding> findings, String defaultName) {
        writeReport(findings, defaultName, null);
    }

    /** {@code meta}!=null → báo cáo cấp-task, luôn xuất (kể cả rỗng). {@code meta}==null → chỉ xuất khi có finding. */
    private void writeReport(List<Finding> findings, String defaultName, java.util.Map<String, String> meta) {
        if (findings.isEmpty() && meta == null) {
            Dialogs.message(root, "Export", "Nothing to export.", Dialogs.Kind.INFO);
            return;
        }
        // Chọn định dạng qua filter: HTML (báo cáo đọc được, mặc định) · JSON · CSV. Đuôi tự thêm theo filter.
        String base = defaultName.replaceFirst("\\.[^.]+$", "");
        JFileChooser chooser = new JFileChooser();
        chooser.setAcceptAllFileFilterUsed(false);
        javax.swing.filechooser.FileNameExtensionFilter html =
                new javax.swing.filechooser.FileNameExtensionFilter("HTML report (*.html)", "html");
        javax.swing.filechooser.FileNameExtensionFilter json =
                new javax.swing.filechooser.FileNameExtensionFilter("JSON (*.json)", "json");
        javax.swing.filechooser.FileNameExtensionFilter csv =
                new javax.swing.filechooser.FileNameExtensionFilter("CSV (*.csv)", "csv");
        chooser.addChoosableFileFilter(html);
        chooser.addChoosableFileFilter(json);
        chooser.addChoosableFileFilter(csv);
        chooser.setFileFilter(html); // mặc định HTML (bám design report)
        chooser.setSelectedFile(new File(base + ".html"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        // Nếu người dùng không gõ đuôi khớp filter đang chọn → tự thêm (tránh ra nhầm định dạng).
        String ext = chooser.getFileFilter() == json ? "json"
                : chooser.getFileFilter() == csv ? "csv" : "html";
        String name = file.getName().toLowerCase(Locale.ROOT);
        if (!name.endsWith(".html") && !name.endsWith(".htm") && !name.endsWith(".json")
                && !name.endsWith(".csv")) {
            file = new File(file.getParentFile(), file.getName() + "." + ext);
        }
        String content = new ReportExporter().render(findings, file.getName(),
                "LLM Injection Fuzzer - report", meta);
        try {
            Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
            Dialogs.message(root, "Export", "Exported report (" + findings.size() + " finding(s)) → "
                    + file.getAbsolutePath(), Dialogs.Kind.SUCCESS);
        } catch (IOException ex) {
            Dialogs.message(root, "Export failed", "Write error: " + ex.getMessage(), Dialogs.Kind.ERROR);
        }
    }

    private static boolean matchesTask(Task t, String q) {
        return t.prompt().toLowerCase(Locale.ROOT).contains(q)
                || t.target().host().toLowerCase(Locale.ROOT).contains(q)
                || t.target().paramName().toLowerCase(Locale.ROOT).contains(q);
    }

    /** Tiêu đề ngắn theo target (bám design "SQLi scan — /login"), prompt đầy đủ để tooltip/dòng phụ. */
    /** Phần chính của tiêu đề: "/path (param)" (không kèm loại "SQLi"). */
    private static String taskSubject(Task t) {
        String path = t.target().path();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        int q = path.indexOf('?');
        if (q > 0) {
            path = path.substring(0, q);
        }
        String param = t.target().paramName();
        String suffix = (param == null || param.isEmpty()) ? "" : " (" + param + ")";
        // Cắt PATH trước (giữ nguyên tên param — thông tin quan trọng hơn) để tổng "path (param)"
        // vừa bề rộng card → không tràn/đè nhãn nguồn bên phải (tránh "bị che").
        int pathBudget = Math.max(8, 26 - suffix.length());
        if (path.length() > pathBudget) {
            path = path.substring(0, pathBudget - 1) + "...";
        }
        return path + suffix;
    }

    private static String taskTitle(Task t) {
        return "SQLi | " + taskSubject(t); // dạng chuỗi (tooltip/khớp tìm kiếm)
    }

    /**
     * Tiêu đề dạng breadcrumb: loại (mờ) + chủ thể (đậm) — sạch, chuyên nghiệp, không dùng dấu chấm
     * tí hon. {@code bold} = font tiêu đề lớn (header) hay thường (card).
     */
    private static JComponent breadcrumb(String kind, String subject, boolean big) {
        return breadcrumb(kind, subject, big, null);
    }

    private static JComponent breadcrumb(String kind, String subject, boolean big, String runId) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 7, 0));
        p.setOpaque(false);
        // Số thứ tự task (vd "t-3") làm badge mờ phía trước → dễ theo dõi khi chạy tuần tự.
        if (runId != null && !runId.isEmpty()) {
            p.add(Widgets.pill(runId, Theme.MUTED));
        }
        p.add(Widgets.pillFilled(kind, Theme.ACCENT)); // "SQLi" = badge màu accent (gọn, chuyên nghiệp)
        JLabel s = new JLabel(subject);
        s.setForeground(Theme.TEXT);
        s.setFont(big ? Theme.H : Theme.SANS_BOLD);
        p.add(s);
        return p;
    }

    /** Tiêu đề "Bold  muted" (vd: Results 39 sends) — không dùng dấu chấm tí hon. */
    private static JComponent titleCount(String bold, String muted) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        p.setOpaque(false);
        JLabel a = new JLabel(bold);
        a.setForeground(Theme.TEXT);
        a.setFont(Theme.SANS_BOLD);
        JLabel b = new JLabel(muted);
        b.setForeground(Theme.MUTED);
        b.setFont(Theme.SANS);
        p.add(a);
        p.add(b);
        return p;
    }

    private static String ellipsize(String s, int max) {
        if (s == null) {
            return "";
        }
        s = s.trim().replaceAll("\\s+", " ");
        return s.length() <= max ? s : s.substring(0, max - 1) + "...";
    }

    private static String sev(Finding f) {
        // Chữ đầy đủ, chữ hoa (chuẩn ngành: Burp/ZAP/CVSS) — pill tự co theo chữ; bỏ viết tắt MED/CRIT
        // cho nhất quán với counter "Critical" + hết mơ hồ.
        return f.severity().name(); // INFO / LOW / MEDIUM / HIGH / CRITICAL
    }

    // Vai trò thực của từng pha: LLM (suy luận/sinh payload) · Oracle (chốt) · Auto (code gửi seed/baseline).
    static Color actorColor(String phase) {
        switch (phase) {
            case "SELECT":
            case "INTERPRET":
            case "ADAPT":
            case "DECIDE":
            case "REPORT":
                return Theme.BLUE; // LLM
            case "CONFIRM":
                return Theme.GREEN; // Oracle chốt
            default: // PROMPT, RECON, PROBE, GENERATING → Auto
                return Theme.MUTED2;
        }
    }

    static String actorName(String phase) {
        switch (phase) {
            case "SELECT":
            case "INTERPRET":
            case "ADAPT":
            case "DECIDE":
            case "REPORT":
                return "LLM";
            case "CONFIRM":
                return "Oracle";
            default:
                return "Auto";
        }
    }

    /** Từ trạng thái viết hoa chữ đầu (Running/Paused/Completed…) cho dòng status card. */
    private static String statusWord(String st) {
        if (st == null || st.isEmpty()) {
            return st;
        }
        return st.charAt(0) + st.substring(1).toLowerCase(Locale.ROOT);
    }

    /** Nhãn rail: Prompt/Generating (prototype) + 8 pha kientruc 4.1. INTERPRET = Interpret signals (LLM). */
    static String railLabel(String phase) {
        switch (phase) {
            case "PROMPT":
                return "Prompt";
            case "RECON":
                return "Recon - baseline";
            case "SELECT":
                return "Select params";
            case "PROBE":
                return "Fuzz params";
            case "INTERPRET":
                return "Interpret signals";
            case "ADAPT":
                return "Adapt payload";
            case "CONFIRM":
                return "Confirm SQLi";
            case "DECIDE":
                return "Decide";
            case "REPORT":
                return "Report";
            case "GENERATING":
                return "Generating...";
            default:
                return phase;
        }
    }

    /** Bấm bước đang chọn lần nữa → bỏ lọc (hiện tất cả). */
    static String nextRailSelection(String current, String clicked) {
        return clicked != null && clicked.equals(current) ? null : clicked;
    }

    /** Index bước từ khoá rail {@code "STEP:i"} (−1 nếu không phải khoá bước, vd "PROMPT"/null). */
    static int stepIndexOf(String key) {
        if (key == null || !key.startsWith("STEP:")) {
            return -1;
        }
        try {
            return Integer.parseInt(key.substring(5));
        } catch (RuntimeException e) {
            return -1;
        }
    }

    /**
     * Khoảng {@code [start, end)} của timeline thuộc bước {@code selStep} (lọc task-progress theo đúng bước).
     * {@code selStep < 0} (không chọn bước) → cả timeline {@code [0, size)}. Clamp an toàn khi stepStarts
     * ngắn hơn (event đang chạy đến). Thuần, test được.
     */
    static int[] stepSegment(List<Integer> stepStarts, int timelineSize, int selStep) {
        if (selStep < 0) {
            return new int[] {0, timelineSize};
        }
        int s = selStep < stepStarts.size() ? stepStarts.get(selStep) : timelineSize;
        int e = (selStep + 1) < stepStarts.size() ? stepStarts.get(selStep + 1) : timelineSize;
        s = Math.max(0, Math.min(s, timelineSize));
        e = Math.max(s, Math.min(e, timelineSize));
        return new int[] {s, e};
    }

    /**
     * Mốc bắt đầu của một bước mới: lùi từ cuối {@code timeline} về trước các thought ({@code String[]{phase,note}})
     * cùng {@code phase} vừa emit — vì {@code phaseNote} emit ở đầu vòng, trước {@code emitStep} → nếu không lùi,
     * mô tả pha rơi vào bước trước còn req/resp (emit sau emitStep) rơi vào bước sau (tách mô tả ↔ kết quả). Không
     * lùi quá {@code prevStepStart} (mốc bước trước) để an toàn với 2 bước cùng pha liên tiếp. Thuần, test được.
     */
    static int stepStartIndex(List<Object> timeline, int prevStepStart, String phase) {
        int start = timeline.size();
        while (start > prevStepStart && timeline.get(start - 1) instanceof String[]
                && phase.equals(((String[]) timeline.get(start - 1))[0])) {
            start--;
        }
        return start;
    }

    /** Lọc trace: null = tất cả; FINDING hiện cùng Confirm. */
    static boolean showTraceLine(String filter, String phase) {
        if (filter == null || phase == null) {
            return filter == null;
        }
        if (filter.equalsIgnoreCase(phase)) {
            return true;
        }
        return "CONFIRM".equals(filter) && "FINDING".equalsIgnoreCase(phase);
    }

    /** Thông báo khi bước chưa chạy. */
    static String railJumpNotice(String key, boolean hasContent) {
        String label = railLabel(key);
        return hasContent ? "Showing: " + label : label + " has not run yet.";
    }

    static boolean hasRailContent(String key, TaskRuntime rt, boolean done) {
        if ("PROMPT".equals(key)) {
            return true;
        }
        if (rt == null) {
            return false;
        }
        if ("PROBE".equals(key) && !rt.attempts.isEmpty()) {
            return true;
        }
        if ("REPORT".equals(key) && done) {
            return true;
        }
        for (String[] line : rt.trace) {
            if (key.equalsIgnoreCase(line[0])) {
                return true;
            }
        }
        return false;
    }

    private static String prettyPhase(String phase) {
        switch (phase) {
            case "SELECT":
                return "Select & prioritize params";
            case "PROBE":
                return "Fuzz params";
            case "INTERPRET":
                return "Interpret signals";
            case "ADAPT":
                return "Adapt payload";
            case "CONFIRM":
                return "Confirm SQLi";
            case "DECIDE":
                return "Decide next";
            case "REPORT":
                return "Report";
            case "RECON":
                return "Recon - baseline";
            case "SYSTEM":
                return "System"; // thông báo điều phối của controller (budget/no-progress) → badge Auto, không phải LLM
            default:
                return phase;
        }
    }

    private static JLabel iconLabel(NavIcon.Kind kind, Color c, String text) {
        JLabel l = new JLabel(text);
        l.setIcon(new NavIcon(kind, 12, c));
        l.setIconTextGap(6);
        l.setForeground(c);
        l.setFont(Theme.SANS);
        return l;
    }

    private static JLabel dotLabel(String text, Color c) {
        return iconLabel(NavIcon.Kind.DOT, c, text); // DOT giờ fill 58% hộp → chấm ~7px nét, không tí hon
    }

    private static JLabel small(String text, Color c) {
        JLabel l = new JLabel(text);
        l.setForeground(c);
        l.setFont(Theme.SANS);
        return l;
    }

    /** Đoạn văn wrap không dùng HTML (Burp LAF tắt HTML trong JLabel → sẽ hiện raw tag). */
    private static JComponent para(String text, Color fg, int cols) {
        JTextArea a = new JTextArea(text);
        a.setColumns(cols);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setEditable(false);
        a.setFocusable(false);
        a.setOpaque(false);
        a.setForeground(fg);
        a.setFont(Theme.SANS);
        a.setBorder(null);
        a.setAlignmentX(Component.LEFT_ALIGNMENT);
        // Ép wrap theo bề rộng ~cols ký tự: set size trước rồi đo height để không bị cắt một dòng.
        int w = a.getPreferredSize().width;
        a.setSize(w, Short.MAX_VALUE);
        int h = a.getPreferredSize().height;
        a.setPreferredSize(new Dimension(w, h));
        a.setMaximumSize(new Dimension(w, h));
        a.setMinimumSize(new Dimension(w, h));
        return a;
    }

    private static JComponent wrapTop(JComponent inner) {
        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(inner, BorderLayout.NORTH);
        return p;
    }

    /**
     * Như {@link #wrapTop} nhưng con bám cả bề rộng và chiều cao viewport khi nội dung ngắn hơn khung →
     * cho phép căn giữa dọc (empty state) bằng vertical glue, cân xứng với panel phải. Nội dung dài hơn
     * khung → {@code tracksViewportHeight=false} → cuộn bình thường như cũ.
     */
    private static JComponent fillViewport(JComponent inner) {
        class Fill extends JPanel implements javax.swing.Scrollable {
            Fill() {
                super(new BorderLayout());
                setOpaque(false);
                add(inner, BorderLayout.CENTER);
            }

            @Override public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }

            @Override public int getScrollableUnitIncrement(java.awt.Rectangle r, int o, int d) { return 24; }

            @Override public int getScrollableBlockIncrement(java.awt.Rectangle r, int o, int d) { return 160; }

            @Override public boolean getScrollableTracksViewportWidth() { return true; }

            @Override public boolean getScrollableTracksViewportHeight() {
                java.awt.Container p = getParent();
                return p instanceof javax.swing.JViewport && p.getHeight() > inner.getPreferredSize().height;
            }
        }
        return new Fill();
    }

    /**
     * Như {@link #wrapTop} nhưng bám bề rộng viewport (Scrollable) → con (rail) rộng đúng bằng viewport,
     * để nhãn {@link WrapText} wrap theo bề rộng thật thay vì tràn ra ngoài rồi bị cắt ngang.
     */
    private static JComponent scrollableTop(JComponent inner) {
        class Top extends JPanel implements javax.swing.Scrollable {
            Top() {
                super(new BorderLayout());
                setOpaque(false);
                add(inner, BorderLayout.NORTH);
            }

            @Override
            public Dimension getPreferredScrollableViewportSize() {
                return getPreferredSize();
            }

            @Override
            public int getScrollableUnitIncrement(java.awt.Rectangle r, int orient, int dir) {
                return 16;
            }

            @Override
            public int getScrollableBlockIncrement(java.awt.Rectangle r, int orient, int dir) {
                return 120;
            }

            @Override
            public boolean getScrollableTracksViewportWidth() {
                return true; // ép rail rộng bằng viewport → WrapText wrap đúng, không tràn/cắt
            }

            @Override
            public boolean getScrollableTracksViewportHeight() {
                return false;
            }
        }
        return new Top();
    }

    /**
     * Đoạn văn wrap tràn bề rộng khung (không cố định số cột như {@link #para}) — chuyên nghiệp hơn,
     * dàn đều khung hình. Chỉ hoạt động đúng khi đặt trong cột {@link #scrollableColumn} (bám viewport).
     */
    private static JComponent flowText(String text, Color fg) {
        // Tự wrap theo bề rộng thực khi vẽ (không phụ thuộc timing của JTextArea trong BoxLayout, vốn
        // hay kẹt chicken-egg). getPreferredSize tính chiều cao theo getWidth() → dàn tràn khung, ổn định.
        return new WrapText(text, fg);
    }

    /** Nhãn nhiều dòng tự ngắt theo bề rộng hiện có (FontMetrics) — dàn tràn khung, không bị cắt. */
    private static final class WrapText extends JComponent {
        /** Giãn dòng cho prose (panel Issue của Burp thoáng hơn fm.getHeight() sát rạt → dễ đọc). */
        private static final double LINE_SPACING = 1.35;

        private final String text;
        private final int fixedWidth;

        WrapText(String text, Color fg) {
            // Font hiển thị nội dung AI: to hơn ~1px so với chữ chung cho dễ đọc (prose), vẫn proportional.
            this(text, fg, Theme.SANS.deriveFont((float) (Theme.SANS.getSize() + 1)), 0);
        }

        WrapText(String text, Color fg, java.awt.Font font) {
            this(text, fg, font, 0);
        }

        /**
         * @param fixedWidth &gt;0: wrap theo bề rộng cố định (vd nhãn rail) → chiều cao tính đúng ngay,
         *                   không vướng chicken-egg của BoxLayout. 0: wrap theo bề rộng thực (nội dung prose).
         */
        WrapText(String text, Color fg, java.awt.Font font, int fixedWidth) {
            this.text = text == null ? "" : text;
            this.fixedWidth = fixedWidth;
            setForeground(fg);
            setFont(font);
            setAlignmentX(Component.LEFT_ALIGNMENT);
            setOpaque(false);
        }

        /** Bề rộng dùng để wrap: cố định (nếu có) hoặc bề rộng thực hiện tại. */
        private int wrapWidth() {
            if (fixedWidth > 0) {
                return fixedWidth;
            }
            return getWidth() > 0 ? getWidth() : 560; // chưa layout → giả định vừa phải
        }

        /** Bước dòng = chiều cao font × giãn dòng (làm tròn) — dùng chung cho đo & vẽ để khỏi lệch. */
        private int lineStep(java.awt.FontMetrics fm) {
            return (int) Math.round(fm.getHeight() * LINE_SPACING);
        }

        @Override
        public void setBounds(int x, int y, int w, int h) {
            boolean widthChanged = w != getWidth();
            super.setBounds(x, y, w, h);
            // Chế độ bề rộng thực (fixedWidth==0): đổi bề rộng → số dòng wrap đổi → tính lại chiều cao;
            // revalidate để cha hỏi lại preferredSize. Chế độ cố định không cần (chiều cao độc lập bề rộng).
            if (widthChanged && fixedWidth == 0) {
                revalidate();
            }
        }

        @Override
        public Dimension getMinimumSize() {
            // Cố định → giữ nguyên cỡ (cột nhãn rail); co giãn → cho BoxLayout thu hẹp để ngắt dòng.
            return fixedWidth > 0 ? getPreferredSize() : new Dimension(1, 1);
        }

        @Override
        public Dimension getMaximumSize() {
            int maxW = fixedWidth > 0 ? fixedWidth : Integer.MAX_VALUE;
            return new Dimension(maxW, getPreferredSize().height);
        }

        @Override
        public Dimension getPreferredSize() {
            int w = wrapWidth();
            java.awt.FontMetrics fm = getFontMetrics(getFont());
            java.util.List<String> lines = wrap(fm, w);
            int lh = lineStep(fm);
            return new Dimension(w, Math.max(lh, lines.size() * lh));
        }

        private java.util.List<String> wrap(java.awt.FontMetrics fm, int maxW) {
            java.util.List<String> out = new java.util.ArrayList<>();
            for (String para : text.split("\n", -1)) {
                StringBuilder line = new StringBuilder();
                for (String word : para.split(" ")) {
                    String trial = line.length() == 0 ? word : line + " " + word;
                    if (fm.stringWidth(trial) > maxW && line.length() > 0) {
                        out.add(line.toString());
                        line = new StringBuilder(word);
                    } else {
                        line = new StringBuilder(trial);
                    }
                }
                out.add(line.toString());
            }
            return out;
        }

        @Override
        protected void paintComponent(java.awt.Graphics g) {
            java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
            applyDesktopTextHints(g2); // khử răng cưa theo hệ thống (LCD) → nét như chữ native của Burp
            g2.setColor(getForeground());
            g2.setFont(getFont());
            java.awt.FontMetrics fm = g2.getFontMetrics();
            int step = lineStep(fm);
            int lead = step - fm.getHeight(); // phần giãn thêm → chia đều trên/dưới baseline
            int y = fm.getAscent() + lead / 2;
            for (String line : wrap(fm, wrapWidth())) {
                g2.drawString(line, 0, y);
                y += step;
            }
            g2.dispose();
        }
    }

    /**
     * Áp hint render chữ của hệ thống (subpixel/LCD nếu Windows bật) để chữ tự vẽ nét y như chữ
     * native của Burp. Thiếu desktop hints (môi trường lạ/headless) → fallback khử răng cưa grayscale.
     */
    private static void applyDesktopTextHints(java.awt.Graphics2D g2) {
        Object hints = java.awt.Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (hints instanceof java.util.Map) {
            g2.setRenderingHints((java.util.Map<?, ?>) hints);
        } else {
            g2.setRenderingHint(java.awt.RenderingHints.KEY_TEXT_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        }
    }

    /** Cột dọc (BoxLayout Y) bám bề rộng viewport → con dùng {@link #flowText} wrap tràn khung. */
    private static JPanel scrollableColumn() {
        class Col extends JPanel implements javax.swing.Scrollable {
            @Override
            public Dimension getPreferredScrollableViewportSize() {
                return getPreferredSize();
            }

            @Override
            public int getScrollableUnitIncrement(java.awt.Rectangle r, int orient, int dir) {
                return 16;
            }

            @Override
            public int getScrollableBlockIncrement(java.awt.Rectangle r, int orient, int dir) {
                return 120;
            }

            @Override
            public boolean getScrollableTracksViewportWidth() {
                return true; // ép con rộng bằng viewport (để text wrap tràn khung, không bị cắt)
            }

            @Override
            public boolean getScrollableTracksViewportHeight() {
                return false;
            }
        }
        Col c = new Col();
        c.setLayout(new BoxLayout(c, BoxLayout.Y_AXIS));
        return c;
    }

    private JComponent sectionCard(String title, JComponent body, JComponent note) {
        Widgets.Card c = new Widgets.Card(10, Theme.PANEL, Theme.BORDER);
        c.setLayout(new BorderLayout());
        c.setBorder(Theme.pad(10, 14, 12, 14));
        c.setAlignmentX(Component.LEFT_ALIGNMENT);
        c.setMaximumSize(new Dimension(Integer.MAX_VALUE, 10000));
        JLabel h = new JLabel(title.toUpperCase(Locale.ROOT));
        h.setForeground(Theme.MUTED2);
        h.setFont(Theme.SANS_BOLD);
        c.add(h, BorderLayout.NORTH);
        JPanel bodyWrap = new JPanel(new BorderLayout());
        bodyWrap.setOpaque(false);
        bodyWrap.setBorder(Theme.pad(8, 0, 0, 0));
        body.setOpaque(false);
        bodyWrap.add(body, BorderLayout.CENTER);
        if (note != null) {
            bodyWrap.add(note, BorderLayout.SOUTH);
        }
        c.add(bodyWrap, BorderLayout.CENTER);
        return c;
    }

    private JPanel grid(int cols, Object... labelThenField) {
        JPanel g = new JPanel(new GridLayout(0, cols, 10, 8));
        g.setOpaque(false);
        for (int i = 0; i + 1 < labelThenField.length; i += 2) {
            g.add(labelled((String) labelThenField[i], (JComponent) labelThenField[i + 1]));
        }
        return g;
    }

    private JPanel labelled(String label, JComponent fieldComp) {
        JPanel p = new JPanel(new BorderLayout(0, 3));
        p.setOpaque(false);
        JLabel l = new JLabel(label);
        l.setForeground(Theme.MUTED);
        l.setFont(Theme.SANS);
        p.add(l, BorderLayout.NORTH);
        p.add(fieldComp, BorderLayout.CENTER);
        return p;
    }

    private void field(JComponent... comps) {
        for (JComponent f : comps) {
            f.setBackground(Theme.PANEL2);
            f.setForeground(Theme.TEXT);
            f.setFont(Theme.SANS);
            if (f instanceof javax.swing.text.JTextComponent) {
                ((javax.swing.text.JTextComponent) f).setCaretColor(Theme.TEXT);
            }
            f.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Theme.BORDER2), Theme.pad(4, 6, 4, 6)));
            f.setPreferredSize(new Dimension(f.getPreferredSize().width, 28));
        }
    }

    private static String text(JTextField f) {
        return f.getText() == null ? "" : f.getText().trim();
    }

    private static String fmtK(long n) {
        return n >= 1000 ? (n / 1000) + "k" : Long.toString(n);
    }

    private static String fmtTime(long ms) {
        long s = ms / 1000;
        return String.format("%d:%02d", s / 60, s % 60);
    }

    // ---------------- Đồng hồ real-time (Time/req/token chạy theo thời gian thực khi RUNNING) ----------------

    /** Trần request để hiển thị mẫu số: của chính task (per-task cfg) nếu biết, else config chung (Settings). */
    private int effMaxRequests(TaskRuntime rt) {
        return rt != null && rt.requestsMax > 0 ? rt.requestsMax : settings.maxRequests();
    }

    /** Trần token để hiển thị mẫu số: của chính task nếu biết, else config chung (Settings). */
    private long effMaxTokens(TaskRuntime rt) {
        return rt != null && rt.tokensMax > 0 ? rt.tokensMax : settings.budgetTokens();
    }

    /**
     * "Time" hiển thị = đồng hồ chạy thực (stopwatch): chạy khi task đang hoạt động, đứng yên khi inactive
     * (user pause hoặc đang chờ user quyết budget), và không bao giờ reset (UX "never reset"). Khi hoạt động
     * trở lại thì re-neo mốc theo elapsed (đã loại inactive từ budget) nên tiếp tục liền mạch, không nhảy.
     */
    private long liveElapsed(Task t, TaskRuntime rt) {
        // Task đã kết thúc (không RUNNING/PAUSED/QUEUED) → "Time" = elapsed chốt từ controller (active-only,
        // khớp footer). Không dùng wall-clock (now − startedAtMs): nếu task xong lúc chưa được chọn thì mốc
        // `started` cũ không đóng băng, mở task ra sẽ phình thành thời gian tường từ lúc start tới lúc user mở.
        // Không mutate rt để khỏi ghi đè hỏng giá trị chuẩn.
        com.llm.injection.fuzzer.model.TaskState st = t.state();
        if (st != com.llm.injection.fuzzer.model.TaskState.RUNNING
                && st != com.llm.injection.fuzzer.model.TaskState.PAUSED
                && st != com.llm.injection.fuzzer.model.TaskState.QUEUED) {
            return rt.elapsedMs;
        }
        // Đang chờ duyệt (Interactive) cũng là inactive (như pause / chờ budget) → đồng hồ đứng, đồng bộ với
        // controller đã loại thời gian chờ duyệt khỏi trần max_time.
        boolean active = st == com.llm.injection.fuzzer.model.TaskState.RUNNING
                && !isAwaitingBudget(t) && !pendingApproval.containsKey(t.id());
        long[] r = stopwatchTick(active, rt.elapsedMs, rt.startedAtMs, rt.clockFrozen,
                System.currentTimeMillis());
        rt.elapsedMs = r[1];
        rt.startedAtMs = r[2];
        rt.clockFrozen = r[3] != 0;
        return r[0];
    }

    /**
     * Logic stopwatch thuần (test được, {@code now} tiêm vào) — đồng hồ "Time" hiển thị:
     * chạy khi active, đứng yên khi inactive (pause / chờ budget), không bao giờ reset.
     *
     * <p>Mấu chốt: khi vừa chuyển sang inactive, chốt giá trị đang TICK (live = now − started) vào elapsed
     * trước khi freeze — nếu không, đồng hồ tụt về mốc {@code TaskProgressEvent} cũ (event cập nhật thưa hơn
     * tick 1Hz). Khi active trở lại thì re-neo {@code started = now − elapsed} nên tiếp liền mạch.</p>
     *
     * @return {@code [displayMs, elapsedMs', startedAtMs', frozen'(0/1)]}
     */
    static long[] stopwatchTick(boolean active, long elapsedMs, long startedAtMs, boolean frozen, long now) {
        if (!active) {
            long e = (!frozen && startedAtMs != 0) ? Math.max(elapsedMs, now - startedAtMs) : elapsedMs;
            return new long[] {e, e, startedAtMs, 1};
        }
        long started = (frozen || startedAtMs == 0) ? now - elapsedMs : startedAtMs;
        long display = Math.max(elapsedMs, now - started);
        return new long[] {display, elapsedMs, started, 0};
    }

    /** Task đang chờ user quyết budget (chạm trần) — coi như inactive cho đồng hồ (giống pause). */
    private boolean isAwaitingBudget(Task t) {
        return controls != null && controls.get(t.id()) != null && controls.get(t.id()).isAwaitingBudget();
    }

    private String statusLineText(Task t, TaskRuntime rt) {
        return t.findings().size() + " finding   " + rt.requests + "/" + effMaxRequests(rt)
                + " req   " + fmtK(rt.tokens) + " tok   " + fmtTime(liveElapsed(t, rt));
    }

    private String footerText(Task t, TaskRuntime rt) {
        com.llm.injection.fuzzer.model.TaskState st = t.state();
        boolean doneState = st != com.llm.injection.fuzzer.model.TaskState.RUNNING
                && st != com.llm.injection.fuzzer.model.TaskState.PAUSED
                && st != com.llm.injection.fuzzer.model.TaskState.QUEUED;
        if (doneState) {
            return st == com.llm.injection.fuzzer.model.TaskState.COMPLETED
                    && (rt.stopReason == null || rt.stopReason.isEmpty())
                    ? "Completed   " + fmtTime(rt.elapsedMs)
                    : "Stop reason: " + prettyStop(rt.stopReason) + "   " + rt.requests + "/"
                            + effMaxRequests(rt) + " req";
        }
        return "Req " + rt.requests + "/" + effMaxRequests(rt)
                + "    Tokens " + fmtK(rt.tokens) + "/" + fmtK(effMaxTokens(rt))
                + "    Time " + fmtTime(liveElapsed(t, rt));
    }

    /** Mỗi giây: nếu task đang chạy → cập nhật text 2 label (status + footer) tại chỗ, không rebuild. */
    private void tickClock() {
        // Counter task list "x/max req" nhảy ~1/giây (không churn mỗi event). Chỉ khi có task đang chạy
        // và list không thu gọn (thu gọn thì hiện collapsedRail, không cần). Rebuild list rẻ hơn nhiều so
        // với rebuild mỗi event, và không đụng detail (CardLayout) → chuyển task vẫn mượt.
        if (!taskListCollapsed && anyTaskRunning()) {
            refreshTaskListCounters();
        }
        Task t = selectedTask();
        if (t == null || t.state() != com.llm.injection.fuzzer.model.TaskState.RUNNING) {
            return;
        }
        TaskRuntime rt = runtimes.get(t.id());
        if (rt == null) {
            return;
        }
        updateLiveLabels(t, rt);
    }

    /** Set text các label live (status/footer/summary tiles) về giá trị hiện tại của task. Dùng ở tick 1Hz và
     *  ngay khi switch task — nếu không, card cache giữ text cũ (giá trị lúc rời task) tới tick sau mới nhảy sang
     *  trạng thái đang chạy (bug: quay lại task A thấy t cũ rồi mới nhảy, không mượt 1 phát). */
    private void updateLiveLabels(Task t, TaskRuntime rt) {
        if (t == null || rt == null) {
            return;
        }
        if (liveStatus != null) {
            liveStatus.setText(statusLineText(t, rt));
        }
        if (liveFooter != null) {
            liveFooter.setText(footerText(t, rt));
        }
        if (sumTimeVal != null) {
            if (sumFindingsVal != null) {
                sumFindingsVal.setText(Integer.toString(t.findings().size()));
            }
            if (sumReqVal != null) {
                sumReqVal.setText(rt.requests + " / " + effMaxRequests(rt));
            }
            if (sumTokVal != null) {
                sumTokVal.setText(fmtK(rt.tokens) + " / " + fmtK(effMaxTokens(rt)));
            }
            sumTimeVal.setText(fmtTime(liveElapsed(t, rt)));
        }
    }

    private boolean anyTaskRunning() {
        for (Task t : taskManager.list()) {
            com.llm.injection.fuzzer.model.TaskState s = t.state();
            if (s == com.llm.injection.fuzzer.model.TaskState.RUNNING
                    || s == com.llm.injection.fuzzer.model.TaskState.QUEUED) {
                return true;
            }
        }
        return false;
    }

    private static DefaultTableModel roModel(Object[] cols) {
        return new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int r, int c) {
                return false;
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

    private static DocumentListener simple(Runnable r) {
        return new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                r.run();
            }

            public void removeUpdate(DocumentEvent e) {
                r.run();
            }

            public void changedUpdate(DocumentEvent e) {
                r.run();
            }
        };
    }

    private static final class TaskRuntime {
        final List<String[]> trace = new ArrayList<>();
        final List<String[]> steps = new ArrayList<>(); // {phase, title} — rail sinh dần theo bước thực tế
        final List<Integer> stepStarts = new ArrayList<>(); // mốc timeline nơi mỗi bước bắt đầu (lọc theo bước)
        final List<com.llm.injection.fuzzer.model.Attempt> attempts = new ArrayList<>();
        // Dòng thời gian nội dung: trộn suy nghĩ (String[]{phase,note}) + request/response (Attempt) theo
        // Đúng thứ tự xảy ra → render "nghĩ → hành động (req/resp) → nghĩ tiếp" đầy đủ, liền mạch.
        final List<Object> timeline = new ArrayList<>();
        int phaseIndex = -1;
        long tokens = 0;
        int requests = 0;
        int requestsMax = 0; // trần của chính task (per-task cfg); 0 = chưa rõ → UI fallback config chung
        long tokensMax = 0;  // trần token của chính task; 0 = chưa rõ → fallback config chung
        long elapsedMs = 0;
        long startedAtMs = 0; // mốc bắt đầu (đồng hồ real-time); 0 = chưa neo
        boolean clockFrozen; // đồng hồ đang đứng (pause/chờ budget) → lần active kế re-neo mốc để không nhảy
        String stopReason = ""; // lý do dừng (budget/no signal/report…) từ TaskStateChangedEvent
        boolean finishing; // UI: đã bấm Finish, chờ ranh giới pha
    }

    /** Toggle switch vẽ tay (label trái, switch phải; xanh khi bật) — bám mockup. */
}
