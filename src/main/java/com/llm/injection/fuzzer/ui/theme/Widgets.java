package com.llm.injection.fuzzer.ui.theme;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingConstants;

/**
 * Component vẽ tay (bo góc, pill, nút phẳng, progress, stat card) để Swing bám sát mockup
 * {@code llm-fuzz-ui-prototype_done.html}. Màu lấy từ {@link Theme} (đổi theo light/dark).
 */
public final class Widgets {

    private Widgets() {
    }

    // ---------- Card bo góc ----------

    public static final class Card extends JPanel {
        private final int radius;
        private Color fill;
        private Color line;

        public Card(int radius, Color fill, Color line) {
            this.radius = radius;
            this.fill = fill;
            this.line = line;
            setOpaque(false);
        }

        public void colors(Color fill, Color line) {
            this.fill = fill;
            this.line = line;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            double w = getWidth();
            double h = getHeight();
            g2.setColor(fill);
            g2.fill(new java.awt.geom.RoundRectangle2D.Double(0, 0, w, h, radius, radius)); // fill đầy (crisp)
            if (line != null) {
                g2.setColor(line);
                g2.setStroke(new java.awt.BasicStroke(1f));
                g2.draw(new java.awt.geom.RoundRectangle2D.Double(0.5, 0.5, w - 1, h - 1, radius, radius));
            }
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static Card card() {
        Card c = new Card(10, Theme.PANEL2, Theme.BORDER);
        c.setLayout(new BorderLayout());
        return c;
    }

    // ---------- Pill / chip ----------

    public static final class Pill extends JLabel {
        private Color fg;
        private boolean filled;

        Pill(String text, Color fg, boolean filled) {
            super(text);
            this.fg = fg;
            this.filled = filled;
            setForeground(filled ? bestOn(fg) : fg);
            setFont(Theme.SANS_BOLD);
            // Padding cân (ngang > dọc) + chữ căn giữa cả 2 trục → pill gọn, chữ nằm chính giữa.
            setBorder(javax.swing.BorderFactory.createEmptyBorder(3, 10, 3, 10));
            setHorizontalAlignment(javax.swing.SwingConstants.CENTER);
            setVerticalAlignment(javax.swing.SwingConstants.CENTER);
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            double w = getWidth();
            double h = getHeight();
            if (filled) {
                g2.setColor(fg);
                g2.fill(new java.awt.geom.RoundRectangle2D.Double(0, 0, w, h, h, h)); // fill đầy (không lệch 1px)
            } else {
                g2.setColor(mix(fg, Theme.BG, 0.80));
                g2.fill(new java.awt.geom.RoundRectangle2D.Double(0.5, 0.5, w - 1, h - 1, h - 1, h - 1));
                g2.setColor(mix(fg, Theme.BG, 0.45));
                g2.setStroke(new java.awt.BasicStroke(1f));
                g2.draw(new java.awt.geom.RoundRectangle2D.Double(0.5, 0.5, w - 1, h - 1, h - 1, h - 1));
            }
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static Pill pill(String text, Color color) {
        return new Pill(text, color, false);
    }

    public static Pill pillFilled(String text, Color color) {
        return new Pill(text, color, true);
    }

    // ---------- Nút phẳng ----------

    public enum Kind { ACCENT, FLAT, GHOST }

    public static JButton button(String text, Kind kind) {
        PillButton b = new PillButton(text, kind);
        return b;
    }

    /** Nút chỉ icon (Send / Pause header) — padding hẹp, không cắt Icon 14px. */
    public static JButton iconButton(javax.swing.Icon icon, Kind kind) {
        PillButton b = new PillButton("", kind);
        b.setIcon(icon);
        b.setBorder(javax.swing.BorderFactory.createEmptyBorder(6, 8, 6, 8));
        java.awt.Dimension d = new java.awt.Dimension(30, 30);
        b.setPreferredSize(d);
        b.setMinimumSize(d);
        b.setMaximumSize(d);
        b.setHorizontalAlignment(SwingConstants.CENTER);
        return b;
    }

    public static final class PillButton extends JButton {
        private final Kind kind;
        private boolean hover;

        PillButton(String text, Kind kind) {
            super(text);
            this.kind = kind;
            setContentAreaFilled(false);
            // setOpaque(false): không để LAF (FlatLaf của Burp) tô nền mặc định hình vuông phủ dưới nền bo tròn
            // tự vẽ → GHOST non-hover (trong suốt) sẽ thành hộp đen, ACCENT/FLAT lộ góc vuông tối. Headless LAF
            // giấu bug này nên chỉ lộ trong Burp thật.
            setOpaque(false);
            setBorderPainted(false);
            setFocusPainted(false);
            setFont(Theme.SANS_BOLD);
            setForeground(kind == Kind.ACCENT ? bestOn(Theme.ACCENT)
                    : (kind == Kind.GHOST ? Theme.MUTED : Theme.TEXT));
            // Khoá màu chữ qua hover/pressed → FlatLaf (Burp) không đổi chữ sang tối khi nhấn giữ. Ta tự vẽ hover.
            lockTextColor(this);
            setBorder(javax.swing.BorderFactory.createEmptyBorder(6, 14, 6, 14));
            setCursor(java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR));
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
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            Color bg;
            if (kind == Kind.ACCENT) {
                bg = hover ? mix(Theme.ACCENT, Color.WHITE, 0.12) : Theme.ACCENT;
            } else if (kind == Kind.FLAT) {
                bg = hover ? mix(Theme.PANEL2, Theme.TEXT, 0.10) : Theme.PANEL2;
            } else {
                bg = hover ? Theme.PANEL2 : new Color(0, 0, 0, 0);
            }
            g2.setColor(bg);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
            if (kind == Kind.FLAT) {
                g2.setColor(Theme.BORDER2);
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
            }
            g2.dispose();
            super.paintComponent(g);
        }
    }

    // ---------- Progress bar ----------

    public static final class Bar extends JComponent {
        private double fraction;
        private Color color = Theme.ACCENT;

        public Bar() {
            setPreferredSize(new Dimension(80, 5));
        }

        public void set(double fraction, Color color) {
            this.fraction = Math.max(0, Math.min(1, fraction));
            this.color = color;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth();
            int h = getHeight();
            g2.setColor(mix(Theme.BORDER, Theme.BG, 0.3));
            g2.fillRoundRect(0, 0, w, h, h, h);
            g2.setColor(color);
            g2.fillRoundRect(0, 0, (int) (w * fraction), h, h, h);
            g2.dispose();
        }
    }

    // ---------- Stat card (FINDINGS / REQUESTS / ...) ----------

    public static Card statCard(String label, String value) {
        Card c = new Card(10, Theme.PANEL, Theme.BORDER);
        c.setLayout(new BorderLayout());
        c.setBorder(javax.swing.BorderFactory.createEmptyBorder(10, 14, 10, 14));
        JLabel l = new JLabel(label.toUpperCase(java.util.Locale.ROOT));
        l.setForeground(Theme.MUTED2);
        l.setFont(Theme.SANS);
        JLabel v = new JLabel(value);
        v.setForeground(Theme.TEXT);
        v.setFont(new java.awt.Font("SansSerif", java.awt.Font.BOLD, 20));
        c.add(l, BorderLayout.NORTH);
        c.add(v, BorderLayout.CENTER);
        return c;
    }

    /** Màu → chuỗi hex {@code #RRGGBB} (cho FlatLaf.style). */
    public static String hex(Color c) {
        return String.format("#%02X%02X%02X", c.getRed(), c.getGreen(), c.getBlue());
    }

    /**
     * Khoá màu chữ nút qua trạng thái pressed/selected = foreground hiện tại → FlatLaf (theme Burp) không đổi
     * chữ sang tối khi nhấn giữ nút (theme Burp đặt {@code pressedForeground} tối → chữ đen, mất chữ trong dark).
     * Cũng tắt rollover (ta tự vẽ hover). Gọi sau {@code setForeground(...)}. An toàn: non-FlatLaf bỏ qua style.
     */
    public static void lockTextColor(javax.swing.AbstractButton b) {
        b.setRolloverEnabled(false);
        Color fg = b.getForeground();
        if (fg != null) {
            String h = hex(fg);
            b.putClientProperty("FlatLaf.style", "pressedForeground: " + h + "; selectedForeground: " + h);
        }
    }

    /** Nhãn giá trị (ô CENTER) của một statCard — để cập nhật realtime (vd Time tick mỗi giây). null nếu không có. */
    public static javax.swing.JLabel statCardValue(Card card) {
        if (card.getLayout() instanceof BorderLayout) {
            java.awt.Component c = ((BorderLayout) card.getLayout()).getLayoutComponent(BorderLayout.CENTER);
            if (c instanceof javax.swing.JLabel) {
                return (javax.swing.JLabel) c;
            }
        }
        return null;
    }

    // ---------- Horizontal bar row (oracle evidence) ----------

    public static JPanel barRow(String label, double fraction, String value, Color color) {
        JPanel row = new JPanel(new BorderLayout(10, 0));
        row.setOpaque(false);
        JLabel l = new JLabel(label);
        l.setForeground(Theme.MUTED);
        l.setFont(Theme.SANS);
        l.setPreferredSize(new Dimension(56, 18));
        Bar bar = new Bar();
        bar.setPreferredSize(new Dimension(10, 14));
        bar.set(fraction, color);
        JLabel v = new JLabel(value);
        v.setForeground(Theme.TEXT);
        v.setFont(Theme.SANS_BOLD);
        v.setHorizontalAlignment(SwingConstants.RIGHT);
        v.setPreferredSize(new Dimension(64, 18));
        row.add(l, BorderLayout.WEST);
        row.add(bar, BorderLayout.CENTER);
        row.add(v, BorderLayout.EAST);
        return row;
    }

    // ---------- helpers ----------

    public static Color mix(Color a, Color b, double t) {
        return new Color(
                (int) (a.getRed() * (1 - t) + b.getRed() * t),
                (int) (a.getGreen() * (1 - t) + b.getGreen() * t),
                (int) (a.getBlue() * (1 - t) + b.getBlue() * t));
    }

    /** Chọn màu chữ tương phản trên nền màu đậm. */
    public static Color bestOn(Color bg) {
        double lum = (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255.0;
        return lum > 0.6 ? new Color(0x14, 0x15, 0x18) : Color.WHITE;
    }

    public static JComponent hstrut(int w) {
        JPanel p = new JPanel();
        p.setOpaque(false);
        p.setPreferredSize(new Dimension(w, 1));
        return p;
    }
}
