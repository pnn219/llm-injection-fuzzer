package com.llm.injection.fuzzer.ui.theme;

import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import javax.swing.JComponent;

/**
 * Nhãn nhiều dòng tự ngắt theo bề rộng thực (FontMetrics) — dùng cho mô tả phụ (vd dưới toggle Settings)
 * mà không bị cắt "…".
 *
 * <p>Không dùng {@code <html>} trong {@link javax.swing.JLabel} vì Burp hiển thị literal (xem ghi chú UI).
 * Chiều cao tính theo {@code getWidth()} nên khi cha cấp bề rộng cụ thể (BorderLayout.CENTER) sẽ wrap đúng;
 * {@code revalidate} khi đổi bề rộng để cha hỏi lại preferredSize.</p>
 */
public final class WrapLabel extends JComponent {

    private static final double LINE_SPACING = 1.3;

    private final String text;

    public WrapLabel(String text, Color fg, Font font) {
        this.text = text == null ? "" : text;
        setForeground(fg);
        setFont(font);
        setAlignmentX(Component.LEFT_ALIGNMENT);
        setOpaque(false);
    }

    private int wrapWidth() {
        return getWidth() > 0 ? getWidth() : 520; // chưa layout → giả định vừa phải
    }

    private int lineStep(FontMetrics fm) {
        return (int) Math.round(fm.getHeight() * LINE_SPACING);
    }

    @Override
    public void setBounds(int x, int y, int w, int h) {
        boolean widthChanged = w != getWidth();
        super.setBounds(x, y, w, h);
        if (widthChanged) {
            revalidate();
        }
    }

    @Override
    public Dimension getMinimumSize() {
        return new Dimension(1, 1);
    }

    @Override
    public Dimension getMaximumSize() {
        return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
    }

    @Override
    public Dimension getPreferredSize() {
        FontMetrics fm = getFontMetrics(getFont());
        int lh = lineStep(fm);
        return new Dimension(wrapWidth(), Math.max(lh, wrap(fm, wrapWidth()).size() * lh));
    }

    private List<String> wrap(FontMetrics fm, int maxW) {
        List<String> out = new ArrayList<>();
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
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        Object hints = Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (hints instanceof Map) {
            g2.setRenderingHints((Map<?, ?>) hints);
        } else {
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                    RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        }
        g2.setColor(getForeground());
        g2.setFont(getFont());
        FontMetrics fm = g2.getFontMetrics();
        int step = lineStep(fm);
        int lead = step - fm.getHeight();
        int y = fm.getAscent() + lead / 2;
        for (String line : wrap(fm, wrapWidth())) {
            g2.drawString(line, 0, y);
            y += step;
        }
        g2.dispose();
    }
}
