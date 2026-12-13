package com.llm.injection.fuzzer.ui.theme;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Locale;

import java.awt.Insets;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.text.JTextComponent;

/**
 * Helper form dùng chung cho các panel UI (Settings/Memory/…): ô nhập tối, section-card, grid nhãn,
 * toggle switch. Dùng {@link Theme}/{@link Widgets}; tránh lặp code giữa các panel sau khi tách
 * {@code MainTab} theo cây 10.1.
 */
public final class Forms {

    private Forms() {
    }

    /**
     * Tô tối + bo tròn nhẹ cho ô nhập 1 dòng (JTextField/JPasswordField…). Bo qua FlatLaf (Burp): arc=8
     * khớp card/combo — không set LineBorder cứng (sẽ đè bo tròn FlatLaf → góc vuông). Padding qua margin.
     * Ô nhiều dòng (JTextArea) dùng {@link #fieldAreaScroll(JTextArea)} để bo ở scrollpane, tránh double-border.
     */
    public static void field(JComponent... comps) {
        for (JComponent f : comps) {
            f.setBackground(Theme.PANEL2);
            f.setForeground(Theme.TEXT);
            f.setFont(Theme.SANS);
            f.putClientProperty("FlatLaf.style", "arc: 8; borderColor: " + Widgets.hex(Theme.BORDER2)
                    + "; focusedBorderColor: " + Widgets.hex(Theme.ACCENT));
            if (f instanceof JTextComponent) {
                ((JTextComponent) f).setCaretColor(Theme.TEXT);
                ((JTextComponent) f).setSelectionColor(Theme.SELECTION);
                ((JTextComponent) f).setMargin(new Insets(5, 8, 5, 8));
            }
            f.setPreferredSize(new Dimension(f.getPreferredSize().width, 30));
        }
    }

    /**
     * Ô nhập nhiều dòng trong {@link JScrollPane}: bo tròn đặt ở SCROLLPANE (arc=8), textarea chỉ padding
     * (không viền) → tránh double-border (textarea-vuông lồng trong scrollpane-bevel). Dùng cho Extra headers.
     */
    public static JScrollPane fieldAreaScroll(JTextArea area) {
        area.setBackground(Theme.PANEL2);
        area.setForeground(Theme.TEXT);
        area.setFont(Theme.SANS);
        area.setCaretColor(Theme.TEXT);
        area.setSelectionColor(Theme.SELECTION);
        area.setBorder(Theme.pad(5, 8, 5, 8)); // chỉ padding, viền do scrollpane vẽ
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        JScrollPane sp = new JScrollPane(area);
        sp.setBackground(Theme.PANEL2);
        sp.getViewport().setBackground(Theme.PANEL2);
        sp.setBorder(BorderFactory.createEmptyBorder()); // bỏ bevel mặc định
        sp.putClientProperty("FlatLaf.style", "arc: 8; borderWidth: 1; borderColor: "
                + Widgets.hex(Theme.BORDER2) + "; focusedBorderColor: " + Widgets.hex(Theme.ACCENT));
        return sp;
    }

    /** Phong cách hóa JComboBox bám chuẩn dark/light, bo góc, chevron không bị trắng, không bị chói sáng khi focus. */
    public static void styleComboBox(javax.swing.JComboBox<?> box) {
        styleComboBox(box, Theme.PANEL2);
    }

    public static void styleComboBox(javax.swing.JComboBox<?> box, Color bg) {
        Color baseBg = bg != null ? bg : Theme.PANEL2;
        box.setBackground(baseBg);
        box.setForeground(Theme.TEXT);
        box.setFont(Theme.SANS);
        box.setOpaque(false); // nền bo tròn do UI.paint vẽ (góc không vuông)
        // Viền bo tròn (radius 10) + padding — thay LineBorder vuông, đồng bộ field/card.
        box.setBorder(new javax.swing.border.AbstractBorder() {
            @Override public java.awt.Insets getBorderInsets(java.awt.Component c) { return new java.awt.Insets(5, 8, 5, 4); }
            @Override public java.awt.Insets getBorderInsets(java.awt.Component c, java.awt.Insets i) { i.set(5, 8, 5, 4); return i; }
            @Override public boolean isBorderOpaque() { return false; }
            @Override public void paintBorder(java.awt.Component c, java.awt.Graphics g, int x, int y, int w, int h) {
                java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(Theme.BORDER2);
                g2.draw(new java.awt.geom.RoundRectangle2D.Double(x + 0.5, y + 0.5, w - 1.5, h - 1.5, 8, 8));
                g2.dispose();
            }
        });
        box.setUI(new javax.swing.plaf.basic.BasicComboBoxUI() {
            @Override
            public void paint(java.awt.Graphics g, javax.swing.JComponent c) {
                java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(c.getBackground());
                g2.fill(new java.awt.geom.RoundRectangle2D.Double(0, 0, c.getWidth(), c.getHeight(), 8, 8));
                g2.dispose();
                super.paint(g, c);
            }

            @Override
            public void paintCurrentValueBackground(java.awt.Graphics g, java.awt.Rectangle bounds, boolean hasFocus) {
                // Không tô (để nền bo tròn ở paint() hiện xuyên qua) — tránh ô vuông đè góc tròn.
            }

            @Override
            public void paintCurrentValue(java.awt.Graphics g, java.awt.Rectangle bounds, boolean hasFocus) {
                // Luôn render giá trị hiện tại với hasFocus = false để tránh BasicComboBoxUI
                // ép màu listBox.getSelectionBackground() (màu xanh/sáng của OS/LAF) đè lên combobox ở Dark mode.
                super.paintCurrentValue(g, bounds, false);
            }

            @Override
            protected javax.swing.plaf.basic.ComboPopup createPopup() {
                javax.swing.plaf.basic.BasicComboPopup popup = new javax.swing.plaf.basic.BasicComboPopup(comboBox) {
                    @Override
                    protected javax.swing.JScrollPane createScroller() {
                        javax.swing.JScrollPane sp = super.createScroller();
                        sp.setBorder(BorderFactory.createLineBorder(Theme.BORDER2));
                        return sp;
                    }
                };
                popup.getList().setBackground(box.getBackground());
                popup.getList().setSelectionBackground(Theme.SELECTION);
                popup.getList().setSelectionForeground(Theme.TEXT);
                return popup;
            }

            @Override
            protected JButton createArrowButton() {
                JButton b = new JButton() {
                    @Override
                    protected void paintComponent(java.awt.Graphics g) {
                        java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                        g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                        // Không tô nền (để nền bo tròn của combo hiện) — chỉ vẽ mũi tên.
                        g2.setColor(Theme.MUTED);
                        int cx = getWidth() / 2;
                        int cy = getHeight() / 2;
                        int[] x = {cx - 4, cx + 4, cx};
                        int[] y = {cy - 2, cy - 2, cy + 3};
                        g2.fillPolygon(x, y, 3);
                        g2.dispose();
                    }
                };
                b.setContentAreaFilled(false);
                b.setBorderPainted(false);
                b.setFocusPainted(false);
                b.setOpaque(false);
                return b;
            }
        });
        box.setRenderer(new javax.swing.DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(javax.swing.JList<?> list, Object value, int index,
                    boolean isSelected, boolean cellHasFocus) {
                JLabel lbl = (JLabel) super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                if (index == -1) {
                    lbl.setOpaque(false);
                    lbl.setBackground(box.getBackground());
                    lbl.setForeground(box.isEnabled() ? Theme.TEXT : Theme.MUTED2);
                } else {
                    lbl.setOpaque(true);
                    lbl.setBackground(isSelected ? Theme.SELECTION : box.getBackground());
                    lbl.setForeground(Theme.TEXT);
                }
                lbl.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
                return lbl;
            }
        });
    }

    /** Thẻ có tiêu đề (section card) bo góc. */
    public static JComponent sectionCard(String title, JComponent body, JComponent note) {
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

    /** Lưới nhãn trên / field dưới theo cặp (label, component). */
    public static JPanel grid(int cols, Object... labelThenField) {
        JPanel g = new JPanel(new GridLayout(0, cols, 10, 8));
        g.setOpaque(false);
        for (int i = 0; i + 1 < labelThenField.length; i += 2) {
            g.add(labelled((String) labelThenField[i], (JComponent) labelThenField[i + 1]));
        }
        return g;
    }

    /** Chú thích phụ muted tự WRAP (cho note của section-card hay dưới field) — không cắt "…". */
    public static JComponent note(String text) {
        return new WrapLabel(text, Theme.MUTED2, Theme.SANS.deriveFont(12f));
    }

    public static JPanel labelled(String label, JComponent fieldComp) {
        JPanel p = new JPanel(new BorderLayout(0, 3));
        p.setOpaque(false);
        JLabel l = new JLabel(label);
        l.setForeground(Theme.MUTED);
        l.setFont(Theme.SANS);
        p.add(l, BorderLayout.NORTH);
        p.add(fieldComp, BorderLayout.CENTER);
        return p;
    }

    public static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s.trim().replace(",", ""));
        } catch (RuntimeException e) {
            return def;
        }
    }

    public static long parseLong(String s, long def) {
        try {
            return Long.parseLong(s.trim().replace(",", ""));
        } catch (RuntimeException e) {
            return def;
        }
    }

    /** Toggle switch (label trái, switch phải; xanh khi bật) — bám mockup Settings. */
    public static final class Switch extends JPanel {
        private boolean sel;
        private final Knob knob = new Knob();

        public Switch(String text, boolean sel) {
            this(text, null, sel);
        }

        /**
         * Toggle 2 dòng: {@code title} đậm + {@code description} phụ tự WRAP (muted) — dùng cho tuỳ chọn
         * cần giải thích dài (vd Safety gateway) thay vì nhồi 1 dòng rồi bị cắt "…". {@code description} null
         * → 1 dòng như cũ.
         */
        public Switch(String title, String description, boolean sel) {
            super(new BorderLayout(10, 0));
            setOpaque(false);
            setBorder(Theme.pad(4, 0, 4, 0));
            this.sel = sel;

            JLabel t = new JLabel(title);
            t.setForeground(Theme.TEXT);
            t.setFont(description == null ? Theme.SANS : Theme.SANS_BOLD);
            if (description == null) {
                add(t, BorderLayout.CENTER); // 1 dòng: label chiếm hết bề rộng
            } else {
                JPanel col = new JPanel(new BorderLayout(0, 2));
                col.setOpaque(false);
                col.add(t, BorderLayout.NORTH);
                col.add(new WrapLabel(description, Theme.MUTED2, Theme.SANS.deriveFont(12f)),
                        BorderLayout.CENTER); // mô tả wrap theo bề rộng cột → không cắt
                add(col, BorderLayout.CENTER);
            }

            // Knob căn trên (thẳng hàng tiêu đề) khi có mô tả nhiều dòng.
            JPanel knobWrap = new JPanel(new BorderLayout());
            knobWrap.setOpaque(false);
            knobWrap.add(knob, BorderLayout.NORTH);
            add(knobWrap, BorderLayout.EAST);

            MouseAdapter click = new MouseAdapter() {
                @Override
                public void mouseClicked(MouseEvent e) {
                    Switch.this.sel = !Switch.this.sel;
                    knob.repaint();
                }
            };
            addMouseListener(click);
            knob.addMouseListener(click);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }

        // Chiều cao = nội dung thực (1 hay nhiều dòng) để BoxLayout không kéo giãn/ cắt.
        @Override
        public Dimension getMaximumSize() {
            return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
        }

        public boolean selected() {
            return sel;
        }

        public void set(boolean v) {
            this.sel = v;
            knob.repaint();
        }

        private final class Knob extends JComponent {
            Knob() {
                setPreferredSize(new Dimension(38, 20));
                setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            }

            @Override
            protected void paintComponent(java.awt.Graphics g) {
                java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
                g2.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING,
                        java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
                int w = 36;
                int h = 18;
                int y = (getHeight() - h) / 2;
                g2.setColor(sel ? Theme.GREEN : Theme.BORDER2);
                g2.fillRoundRect(0, y, w, h, h, h);
                g2.setColor(java.awt.Color.WHITE);
                int d = h - 4;
                int x = sel ? (w - d - 2) : 2;
                g2.fillOval(x, y + 2, d, d);
                g2.dispose();
            }
        }
    }

    /** Khung dọc (BoxLayout Y) trong suốt. */
    public static JPanel vbox(JComponent... rows) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setOpaque(false);
        for (JComponent r : rows) {
            p.add(r);
        }
        return p;
    }

    /** Toolbar flow trái/phải. */
    public static JPanel flow(int align, int hgap, Component... items) {
        JPanel p = new JPanel(new FlowLayout(align, hgap, 0));
        p.setOpaque(false);
        for (Component c : items) {
            p.add(c);
        }
        return p;
    }
}
