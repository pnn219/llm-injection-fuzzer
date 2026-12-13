package com.llm.injection.fuzzer.ui.theme;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;

import javax.swing.JComponent;
import javax.swing.Timer;

/**
 * Thanh tiến trình không xác định (indeterminate) — một đoạn sáng chạy QUA lại trên nền mờ để báo
 * "đang chạy" trực quan (kiểu loading bar). Vị trí tính theo đồng hồ hệ thống nên animation vẫn mượt
 * dù component bị dựng lại mỗi lần UI refresh. {@link Timer} tự start khi gắn vào cây, stop khi gỡ.
 */
public final class MarqueeBar extends JComponent {

    private static final long PERIOD_MS = 1300L; // 1 lượt qua-lại / 1.3s

    private final Color accent;
    private final int barH;
    private final Timer timer;

    public MarqueeBar(Color accent) {
        this(accent, 3);
    }

    public MarqueeBar(Color accent, int height) {
        this.accent = accent;
        this.barH = Math.max(2, height);
        setOpaque(false);
        setPreferredSize(new Dimension(10, barH));
        this.timer = new Timer(30, e -> repaint());
        this.timer.setRepeats(true);
    }

    @Override
    public Dimension getMaximumSize() {
        return new Dimension(Integer.MAX_VALUE, barH); // dàn ngang full, cao cố định
    }

    @Override
    public Dimension getMinimumSize() {
        return new Dimension(1, barH);
    }

    @Override
    public void addNotify() {
        super.addNotify();
        timer.start();
    }

    @Override
    public void removeNotify() {
        timer.stop();
        super.removeNotify();
    }

    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        int w = getWidth();
        int h = getHeight();
        // Nền track mờ.
        g2.setColor(Widgets.mix(accent, Theme.PANEL, 0.82));
        g2.fillRect(0, 0, w, h);
        // Đoạn sáng chạy qua-lại (ping-pong) bằng ease sin → mượt, đổi chiều êm ở hai đầu.
        int segW = Math.max(80, w / 4);
        double phase = (System.currentTimeMillis() % PERIOD_MS) / (double) PERIOD_MS; // 0..1
        double pos = (1 - Math.cos(phase * 2 * Math.PI)) / 2.0; // 0→1→0 (ping-pong, ease)
        int x = (int) Math.round((w - segW) * pos);
        g2.setColor(accent);
        g2.fillRoundRect(x, 0, segW, h, h, h);
        g2.dispose();
    }
}
