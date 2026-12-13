package com.llm.injection.fuzzer.ui.theme;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;

import javax.swing.JComponent;
import javax.swing.Timer;

/**
 * Spinner xoay tròn (loader-circle) — vẽ {@link NavIcon.Kind#SPINNER} quay liên tục bằng một
 * {@link Timer} Swing. Góc quay tính theo đồng hồ hệ thống nên animation vẫn mượt dù component bị
 * dựng lại mỗi lần UI refresh (real-time). Timer tự start khi gắn vào cây và stop khi gỡ (không rò).
 */
public final class Spinner extends JComponent {

    private static final long PERIOD_MS = 800L; // 1 vòng / 0.8s

    private final int size;
    private final NavIcon icon;
    private final Timer timer;

    public Spinner(int size, Color color) {
        this.size = size;
        this.icon = new NavIcon(NavIcon.Kind.SPINNER, size, color);
        setOpaque(false);
        Dimension d = new Dimension(size, size);
        setPreferredSize(d);
        setMinimumSize(d);
        setMaximumSize(d);
        this.timer = new Timer(60, e -> repaint());
        this.timer.setRepeats(true);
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
        double cx = getWidth() / 2.0;
        double cy = getHeight() / 2.0;
        double angle = ((System.currentTimeMillis() % PERIOD_MS) / (double) PERIOD_MS) * (2 * Math.PI);
        g2.rotate(angle, cx, cy);
        icon.paintIcon(this, g2, (int) Math.round(cx - size / 2.0), (int) Math.round(cy - size / 2.0));
        g2.dispose();
    }
}
