package com.llm.injection.fuzzer.ui.theme;

import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.util.Locale;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.border.Border;

/**
 * Bảng màu + helper giao diện theo prototype {@code llm-fuzz-ui-prototype_done.html}. Hỗ trợ
 * <b>Dark</b> (mặc định, bám prototype) và <b>Light</b>. Màu để {@code public static} (không final) và
 * đổi theo {@link #setMode}; UI dựng lại để nhận màu mới. Áp màu tường minh vì Burp có Look&Feel riêng.
 */
public final class Theme {

    public enum Mode {
        DARK, LIGHT;

        public static Mode parse(String s) {
            return s != null && s.equalsIgnoreCase("light") ? LIGHT : DARK;
        }

        public String key() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    private static Mode mode = Mode.DARK;

    // Palette hiện hành (đổi theo mode).
    public static Color BG;
    public static Color PANEL;
    public static Color PANEL2;
    public static Color BORDER;
    public static Color BORDER2;
    public static Color TEXT;
    public static Color MUTED;
    public static Color MUTED2;
    public static Color ACCENT;
    public static Color GREEN;
    public static Color BLUE;
    public static Color AMBER;
    public static Color RED;
    public static Color SELECTION;

    public static Color CARD_SELECTED_BG;
    public static Color CARD_SELECTED_BORDER;
    public static Color BUTTON_SECONDARY_BG;
    public static Color BADGE_BG;

    /** Chọn font physical đầu tiên có sẵn (đẹp hơn logical "SansSerif"/"Monospaced"); fallback an toàn. */
    private static Font firstFont(int style, int size, String... names) {
        try {
            java.util.Set<String> avail = new java.util.HashSet<>(java.util.Arrays.asList(
                    java.awt.GraphicsEnvironment.getLocalGraphicsEnvironment()
                            .getAvailableFontFamilyNames()));
            for (String n : names) {
                if (avail.contains(n)) {
                    return new Font(n, style, size);
                }
            }
        } catch (RuntimeException ignored) {
            // môi trường lạ → dùng fallback cuối
        }
        return new Font(names[names.length - 1], style, size);
    }

    // Không final: có thể thay bằng chính font của Burp khi chạy trong Burp (adoptBurpFonts) để hoà hợp UI.
    public static Font SANS = firstFont(Font.PLAIN, 14, "Segoe UI", "Inter", "SansSerif");
    public static Font SANS_BOLD = firstFont(Font.BOLD, 14, "Segoe UI", "Inter", "SansSerif");
    public static Font MONO = firstFont(Font.PLAIN, 13, "Consolas", "JetBrains Mono",
            "DejaVu Sans Mono", "Monospaced");
    public static Font H = firstFont(Font.BOLD, 16, "Segoe UI", "Inter", "SansSerif");

    /**
     * Dùng chính font của Burp (hoà hợp giao diện). {@code uiFont} = font label của LAF Burp
     * ({@code UIManager.getFont("Label.font")}); {@code monoFont} = font editor
     * ({@code userInterface().currentEditorFont()}). Gọi một lần trước khi dựng UI. null → giữ mặc định.
     */
    public static void adoptBurpFonts(Font uiFont, Font monoFont) {
        if (uiFont != null) {
            // +1 so với font Burp cho dễ đọc (người dùng muốn cỡ chữ to hơn chút).
            int base = (uiFont.getSize() > 0 ? uiFont.getSize() : 13) + 1;
            SANS = uiFont.deriveFont(Font.PLAIN, (float) base);
            SANS_BOLD = uiFont.deriveFont(Font.BOLD, (float) base);
            H = uiFont.deriveFont(Font.BOLD, (float) (base + 2));
        }
        if (monoFont != null) {
            MONO = monoFont.deriveFont((float) ((monoFont.getSize() > 0 ? monoFont.getSize() : 12) + 1));
        }
    }

    static {
        mode = detectFromBurp();
        applyPalette();
    }

    private Theme() {
    }

    public static Mode mode() {
        return mode;
    }

    public static boolean isDark() {
        return mode == Mode.DARK;
    }

    public static Mode detectFromBurp() {
        Color bg = javax.swing.UIManager.getColor("Panel.background");
        if (bg != null) {
            double luma = 0.2126 * bg.getRed() + 0.7152 * bg.getGreen() + 0.0722 * bg.getBlue();
            return luma < 128 ? Mode.DARK : Mode.LIGHT;
        }
        return Mode.DARK;
    }

    public static void setMode(Mode m) {
        mode = m == null ? Mode.DARK : m;
        applyPalette();
    }

    public static void toggle() {
        setMode(mode == Mode.DARK ? Mode.LIGHT : Mode.DARK);
    }

    private static void applyPalette() {
        if (mode == Mode.LIGHT) {
            BG = new Color(0xf6, 0xf8, 0xfa);
            PANEL = new Color(0xff, 0xff, 0xff);
            PANEL2 = new Color(0xf0, 0xf2, 0xf5);
            BORDER = new Color(0xd0, 0xd7, 0xde);
            BORDER2 = new Color(0xaf, 0xb8, 0xc1);
            TEXT = new Color(0x1f, 0x23, 0x28);
            MUTED = new Color(0x57, 0x60, 0x6a);
            MUTED2 = new Color(0x8c, 0x95, 0x9f);
            ACCENT = new Color(0xe8, 0x59, 0x0c);
            GREEN = new Color(0x1a, 0x7f, 0x37);
            BLUE = new Color(0x09, 0x69, 0xda);
            AMBER = new Color(0x9a, 0x67, 0x00);
            RED = new Color(0xcf, 0x22, 0x2e);
            SELECTION = new Color(0xdd, 0xe8, 0xff);
            CARD_SELECTED_BG = new Color(0xdd, 0xf4, 0xff);
            CARD_SELECTED_BORDER = new Color(0x54, 0xae, 0xff);
            BUTTON_SECONDARY_BG = new Color(0xea, 0xee, 0xf2);
            BADGE_BG = new Color(0xea, 0xee, 0xf2);
        } else {
            BG = new Color(0x14, 0x15, 0x18);
            PANEL = new Color(0x1b, 0x1c, 0x1f);
            PANEL2 = new Color(0x24, 0x26, 0x2a);
            BORDER = new Color(0x2a, 0x2c, 0x30);
            BORDER2 = new Color(0x3a, 0x3d, 0x42);
            TEXT = new Color(0xec, 0xed, 0xef);
            MUTED = new Color(0xc2, 0xc6, 0xcc); // text phụ bậc 1 — nâng cho rõ trên nền tối (cũ #b3b7bd)
            MUTED2 = new Color(0x9e, 0xa4, 0xac); // text phụ bậc 2 (label/section/timestamp) — nâng từ #8c9199 cho dễ đọc
            ACCENT = new Color(0xff, 0x66, 0x33);
            GREEN = new Color(0x3f, 0xb9, 0x50);
            BLUE = new Color(0x5b, 0x9b, 0xf0);
            AMBER = new Color(0xf0, 0xb2, 0x4a);
            RED = new Color(0xe5, 0x5b, 0x5b);
            SELECTION = new Color(0x2a, 0x34, 0x44);
            CARD_SELECTED_BG = new Color(0x1b, 0x27, 0x40);
            CARD_SELECTED_BORDER = new Color(0x2d, 0x4a, 0x7a);
            BUTTON_SECONDARY_BG = new Color(0x2c, 0x2f, 0x33);
            BADGE_BG = new Color(0x24, 0x26, 0x29);
        }
    }

    public static Border titled(String title) {
        return BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(BORDER), title, 0, 0, SANS_BOLD, MUTED);
    }

    public static Border pad(int top, int left, int bottom, int right) {
        return BorderFactory.createEmptyBorder(top, left, bottom, right);
    }

    /** Nhãn "chip" bo tròn, màu theo loại. */
    public static JLabel chip(String text, Color color) {
        JLabel l = new JLabel(" " + text + " ");
        l.setOpaque(true);
        l.setBackground(blend(color, BG, 0.80));
        l.setForeground(color);
        l.setFont(SANS_BOLD);
        l.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(blend(color, BG, 0.5)),
                BorderFactory.createEmptyBorder(1, 6, 1, 6)));
        return l;
    }

    /** Màu chip theo trạng thái/verdict/severity (chuỗi tự do). */
    public static Color statusColor(String s) {
        if (s == null) {
            return MUTED;
        }
        String v = s.toLowerCase(Locale.ROOT);
        if (v.contains("crit")) {
            return RED;
        }
        if (v.contains("confirm") || v.contains("vulnerable") || v.contains("complete")
                || v.contains("done") || v.equals("high")) {
            return GREEN;
        }
        if (v.contains("run") || v.contains("signal") || v.contains("fuzz") || v.contains("queue")) {
            return BLUE;
        }
        if (v.contains("stop") || v.contains("budget") || v.contains("pause") || v.equals("med")
                || v.contains("medium") || v.contains("warn")) {
            return AMBER;
        }
        if (v.contains("fail") || v.contains("error")) {
            return RED;
        }
        return MUTED;
    }

    public static JLabel title(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(TEXT);
        l.setFont(H);
        return l;
    }

    public static JLabel muted(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(MUTED);
        l.setFont(SANS);
        return l;
    }

    public static void styleTable(JTable t) {
        t.setBackground(PANEL);
        t.setForeground(TEXT);
        t.setGridColor(BORDER);
        t.setRowHeight(22);
        t.setFont(SANS);
        t.setSelectionBackground(SELECTION);
        t.setSelectionForeground(mode == Mode.LIGHT ? TEXT : Color.WHITE);
        t.setShowVerticalLines(false);
        // Mặc định JTable căn phải cột số (#, Stat, Length…) → lệch với header/text căn trái. Ép căn trái đồng bộ.
        javax.swing.table.DefaultTableCellRenderer left = new javax.swing.table.DefaultTableCellRenderer();
        left.setHorizontalAlignment(javax.swing.SwingConstants.LEFT);
        t.setDefaultRenderer(Object.class, left);
        t.setDefaultRenderer(Number.class, left);
        javax.swing.table.JTableHeader header = t.getTableHeader();
        if (header != null) {
            header.setBackground(PANEL2);
            header.setForeground(MUTED);
            header.setFont(SANS_BOLD);
            // Header căn trái để thẳng hàng với dữ liệu (ô data mặc định căn trái) — tránh lệch cột.
            javax.swing.table.TableCellRenderer base = header.getDefaultRenderer();
            header.setDefaultRenderer((table, value, isSelected, hasFocus, row, col) -> {
                java.awt.Component c = base.getTableCellRendererComponent(
                        table, value, isSelected, hasFocus, row, col);
                if (c instanceof javax.swing.JLabel) {
                    javax.swing.JLabel jl = (javax.swing.JLabel) c;
                    jl.setHorizontalAlignment(javax.swing.SwingConstants.LEADING);
                    jl.setFont(SANS_BOLD);
                    jl.setForeground(MUTED);
                    jl.setBackground(PANEL2);
                }
                return c;
            });
        }
    }

    public static JScrollPane scroll(Component view) {
        JScrollPane sp = new JScrollPane(view);
        sp.setBorder(BorderFactory.createLineBorder(BORDER));
        sp.getViewport().setBackground(PANEL);
        return sp;
    }

    private static Color blend(Color a, Color b, double t) {
        return new Color(
                (int) (a.getRed() * (1 - t) + b.getRed() * t),
                (int) (a.getGreen() * (1 - t) + b.getGreen() * t),
                (int) (a.getBlue() * (1 - t) + b.getBlue() * t));
    }
}
