package com.llm.injection.fuzzer.ui.memory;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableModel;

import com.llm.injection.fuzzer.memory.FindingRecord;
import com.llm.injection.fuzzer.memory.KnowledgeBase;
import com.llm.injection.fuzzer.model.Dbms;
import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.ui.theme.Dialogs;
import com.llm.injection.fuzzer.ui.theme.Forms;
import com.llm.injection.fuzzer.ui.theme.Theme;
import com.llm.injection.fuzzer.ui.theme.Widgets;

/**
 * Tab Memory: duyệt KnowledgeBase (stats + search + filter
 * type/outcome + bảng). Tách khỏi {@code MainTab}; chỉ đọc memory (không phải tool LLM).
 */
public final class MemoryPanel {

    private final KnowledgeBase knowledgeBase; // nullable
    private final Consumer<List<Finding>> exporter;

    private final DefaultTableModel model = new DefaultTableModel(
            new Object[] {"#", "Context signature", "Working payload", "Type", "DBMS", "Outcome",
                    "Hits", "Last seen"}, 0) {
        @Override
        public boolean isCellEditable(int r, int c) {
            return false;
        }
    };
    private final JTextField search = new JTextField();
    private final JLabel stats = new JLabel();
    private String typeFilter = "All";
    private String outcomeFilter = "All";
    private final JPanel root = new JPanel(new BorderLayout());
    private JTable table; // gán ở build() để nút Delete đọc dòng đang chọn
    private final List<FindingRecord> rows = new ArrayList<>(); // song song với model rows (để map row→record)

    public MemoryPanel(KnowledgeBase knowledgeBase, Consumer<List<Finding>> exporter) {
        this.knowledgeBase = knowledgeBase;
        this.exporter = exporter;
        build();
        refresh();
    }

    public JComponent component() {
        return root;
    }

    private void build() {
        root.removeAll();
        root.setBackground(Theme.BG);
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(Theme.BG);
        bar.setBorder(Theme.pad(12, 16, 6, 16));
        JPanel bl = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        bl.setOpaque(false);
        JLabel t = new JLabel("Knowledge base");
        t.setForeground(Theme.TEXT);
        t.setFont(Theme.H);
        bl.add(t);
        stats.setForeground(Theme.MUTED);
        bl.add(stats);
        bar.add(bl, BorderLayout.WEST);
        JPanel br = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        br.setOpaque(false);
        Forms.field(search);
        search.setPreferredSize(new Dimension(240, 26));
        search.putClientProperty("JTextField.placeholderText", "Search host, param, payload");
        search.putClientProperty("FlatLaf.style", "placeholderForeground: #8C9199");
        search.getDocument().addDocumentListener(simple(this::refresh));
        br.add(search);
        JButton del = Widgets.button("Delete", Widgets.Kind.FLAT);
        del.setToolTipText("Delete the selected memory record");
        del.addActionListener(a -> deleteSelected());
        br.add(del);
        JButton clear = Widgets.button("Clear all", Widgets.Kind.FLAT);
        clear.setToolTipText("Delete all memory records");
        clear.addActionListener(a -> clearAll());
        br.add(clear);
        JButton export = Widgets.button("Export memory", Widgets.Kind.FLAT);
        export.setToolTipText("Export all remembered findings (whole memory DB)");
        export.addActionListener(a -> doExport());
        br.add(export);
        bar.add(br, BorderLayout.EAST);

        // WrapLayout: đủ 8 kỹ thuật + 2 outcome có thể tràn → xuống hàng gọn, không bị cắt.
        JPanel filters = new JPanel(new com.llm.injection.fuzzer.ui.WrapLayout(FlowLayout.LEFT, 6, 4));
        filters.setBackground(Theme.BG);
        filters.setBorder(Theme.pad(0, 16, 6, 16));
        // Nhãn lấy từ Technique.displayName() — nguồn tên duy nhất, đồng bộ với chip New Task + cột bảng.
        filters.add(filterPill("All", true));
        for (Technique tq : Technique.values()) {
            filters.add(filterPill(tq.displayName(), true));
        }
        JLabel sep = new JLabel("|");
        sep.setForeground(Theme.BORDER2);
        filters.add(sep);
        for (String oc : new String[] {"Vulnerable", "Not vulnerable"}) {
            filters.add(filterPill(oc, false));
        }

        table = new JTable(model);
        Theme.styleTable(table);
        table.setRowHeight(Math.max(24, table.getRowHeight()));
        table.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        applyRenderers(table);
        JScrollPane sp = new JScrollPane(table);
        sp.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        sp.getViewport().setBackground(Theme.PANEL);

        JPanel top = new JPanel(new BorderLayout());
        top.setBackground(Theme.BG);
        top.add(bar, BorderLayout.NORTH);
        top.add(filters, BorderLayout.SOUTH);
        root.add(top, BorderLayout.NORTH);
        root.add(sp, BorderLayout.CENTER);
    }

    private JComponent filterPill(String label, boolean type) {
        boolean active = type ? label.equals(typeFilter) : label.equals(outcomeFilter);
        JButton b = Widgets.button(label, active ? Widgets.Kind.ACCENT : Widgets.Kind.FLAT);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(a -> {
            if (type) {
                typeFilter = label.equals(typeFilter) ? "All" : label;
            } else {
                outcomeFilter = label.equals(outcomeFilter) ? "All" : label;
            }
            build();
            refresh();
            root.revalidate();
            root.repaint();
        });
        return b;
    }

    private void applyRenderers(JTable table) {
        javax.swing.table.TableColumnModel cm = table.getColumnModel();
        int[] w = {44, 270, 240, 90, 80, 110, 46, 84}; // cột 0 = "#" (thứ tự hiển thị)
        for (int k = 0; k < w.length && k < cm.getColumnCount(); k++) {
            cm.getColumn(k).setPreferredWidth(w[k]);
        }
        cm.getColumn(2).setCellRenderer(new PayloadRenderer()); // Working payload: mono + màu theo outcome
        cm.getColumn(5).setCellRenderer(new OutcomePillRenderer()); // Outcome: pill xanh/xám
    }

    /** Nhãn kỹ thuật cho bảng/filter/xoá — dùng chung Technique.displayName() (đồng bộ với chip New Task). */
    private static String friendlyType(Technique t) {
        return t.displayName();
    }

    private static String friendlyDbms(Dbms d) {
        switch (d) {
            case MYSQL:
                return "MySQL";
            case POSTGRESQL:
                return "Postgres";
            case MSSQL:
                return "MSSQL";
            case ORACLE:
                return "Oracle";
            case SQLITE:
                return "SQLite";
            default:
                return "-";
        }
    }

    private static boolean isVulnerable(String outcome) {
        return outcome != null && outcome.toLowerCase(Locale.ROOT).contains("confirm");
    }

    /** Working payload: monospace; xanh nếu Vulnerable, xám nếu Not vulnerable. */
    private static final class PayloadRenderer extends javax.swing.table.DefaultTableCellRenderer {
        @Override
        public java.awt.Component getTableCellRendererComponent(JTable t, Object v, boolean sel,
                boolean foc, int row, int col) {
            super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            setFont(Theme.MONO);
            if (!sel) {
                Object oc = t.getModel().getValueAt(t.convertRowIndexToModel(row), 5);
                boolean vuln = oc != null && "Vulnerable".equals(oc.toString());
                setForeground(vuln ? Theme.GREEN : Theme.MUTED);
            }
            return this;
        }
    }

    /** Outcome: pill bo tròn — Vulnerable (xanh) / Not vulnerable (xám). */
    private static final class OutcomePillRenderer extends javax.swing.table.DefaultTableCellRenderer {
        OutcomePillRenderer() {
            setOpaque(false);
        }

        @Override
        protected void paintComponent(java.awt.Graphics g) {
            String s = getText() == null ? "" : getText();
            if (s.isEmpty()) {
                return;
            }
            Color c = "Vulnerable".equals(s) ? Theme.GREEN : Theme.MUTED2;
            java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
            g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setFont(getFont());
            java.awt.FontMetrics fm = g2.getFontMetrics();
            int tw = fm.stringWidth(s);
            int pad = 9;
            int h = Math.min(18, getHeight() - 6);
            int y = (getHeight() - h) / 2;
            g2.setColor(Widgets.mix(c, Theme.PANEL, 0.82));
            g2.fillRoundRect(3, y, tw + pad * 2, h, h, h);
            g2.setColor(c);
            g2.drawString(s, 3 + pad, y + (h - fm.getHeight()) / 2 + fm.getAscent());
            g2.dispose();
        }
    }

    public void refresh() {
        model.setRowCount(0);
        rows.clear();
        if (knowledgeBase == null) {
            stats.setText("");
            return;
        }
        String q = search.getText() == null ? "" : search.getText().trim().toLowerCase(Locale.ROOT);
        String typ = mapType(typeFilter);
        Set<String> hosts = new HashSet<>();
        int count = 0;
        try {
            for (FindingRecord r : knowledgeBase.all(2000)) {
                Finding f = r.finding();
                if (typ != null && !f.technique().name().equalsIgnoreCase(typ)) {
                    continue;
                }
                boolean vuln = isVulnerable(r.outcome());
                if ("Vulnerable".equals(outcomeFilter) && !vuln) {
                    continue;
                }
                if ("Not vulnerable".equals(outcomeFilter) && vuln) {
                    continue;
                }
                // Target dạng URL + param trong ngoặc (chuyên nghiệp, không dùng dấu "·" phân tách rời rạc).
                String sig = f.target().host() + f.target().path() + " (" + f.target().paramName() + ")";
                if (!q.isEmpty() && !(sig.toLowerCase(Locale.ROOT).contains(q)
                        || f.payload().rendered().toLowerCase(Locale.ROOT).contains(q))) {
                    continue;
                }
                // Not-vulnerable: Type/DBMS = "—" (bám design); payload = lý do (vd blocked by WAF).
                // Cột "#" = thứ tự hiển thị (1-based) cho trực quan, khớp thứ tự liệt kê của KnowledgeBase.all().
                model.addRow(new Object[] {count + 1, sig, f.payload().rendered(),
                        vuln ? friendlyType(f.technique()) : "-",
                        vuln ? friendlyDbms(f.dbms()) : "-",
                        vuln ? "Vulnerable" : "Not vulnerable",
                        r.hits(), age(r.recordedAtEpochMs())});
                rows.add(r); // song song model row → để Delete map lại sig+technique
                hosts.add(f.target().host());
                count++;
            }
            stats.setText(count + " findings   " + hosts.size() + " hosts");
        } catch (RuntimeException ignored) {
            stats.setText("(db not ready)");
        }
    }

    /** Xóa bản ghi memory đang chọn (sig + technique), có hỏi xác nhận. */
    private void deleteSelected() {
        if (knowledgeBase == null || table == null) {
            return;
        }
        int view = table.getSelectedRow();
        if (view < 0) {
            Dialogs.message(root, "Memory", "Select a row in the table to delete.", Dialogs.Kind.INFO);
            return;
        }
        int idx = table.convertRowIndexToModel(view);
        if (idx < 0 || idx >= rows.size()) {
            return;
        }
        FindingRecord r = rows.get(idx);
        Finding f = r.finding();
        String label = f.target().host() + f.target().path() + " (" + f.target().paramName() + ")  -  "
                + friendlyType(f.technique());
        if (!Dialogs.confirm(root, "Delete memory", "Delete this memory record?\n" + label,
                "Delete", "Cancel", Dialogs.Kind.WARNING)) {
            return;
        }
        try {
            knowledgeBase.delete(r.sigHash(), f.technique());
        } catch (RuntimeException e) {
            Dialogs.message(root, "Memory", "Delete failed: " + e.getMessage(), Dialogs.Kind.ERROR);
        }
        refresh();
    }

    /** Xóa toàn bộ memory, có hỏi xác nhận. */
    private void clearAll() {
        if (knowledgeBase == null) {
            return;
        }
        if (rows.isEmpty()) {
            return;
        }
        if (!Dialogs.confirm(root, "Clear memory", "Delete ALL memory records? This cannot be undone.",
                "Clear all", "Cancel", Dialogs.Kind.WARNING)) {
            return;
        }
        try {
            knowledgeBase.deleteAll();
        } catch (RuntimeException e) {
            Dialogs.message(root, "Memory", "Delete failed: " + e.getMessage(), Dialogs.Kind.ERROR);
        }
        refresh();
    }

    private void doExport() {
        if (knowledgeBase == null || exporter == null) {
            return;
        }
        List<Finding> all = new ArrayList<>();
        try {
            for (FindingRecord r : knowledgeBase.all(100000)) {
                all.add(r.finding());
            }
        } catch (RuntimeException e) {
            return;
        }
        exporter.accept(all);
    }

    /** Nhãn filter (= Technique.displayName()) → tên enum để so khớp; "All"/outcome → null. */
    private static String mapType(String filter) {
        for (Technique t : Technique.values()) {
            if (t.displayName().equals(filter)) {
                return t.name();
            }
        }
        return null;
    }

    private static String age(long epochMs) {
        long min = Math.max(0, System.currentTimeMillis() - epochMs) / 60000;
        if (min < 1) {
            return "just now";
        }
        if (min < 60) {
            return min + "m";
        }
        long hr = min / 60;
        return hr < 24 ? hr + "h" : (hr / 24) + "d";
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
}
