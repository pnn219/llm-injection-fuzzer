package com.llm.injection.fuzzer.ui.theme;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;

import javax.swing.Icon;

/**
 * Icon Lucide (ISC, viewBox 24, stroke 2) vẽ qua {@link SvgPath}. Burp LAF không render glyph Unicode.
 * Path lấy từ lucide-static 0.468.0; sparkle 4 cánh / collapse rail lấy đúng SVG prototype.
 */
public final class NavIcon implements Icon {

    public enum Kind {
        TASKS, MEMORY, SETTINGS, MOON, SUN,
        CHEVRON_DOWN, CHEVRON_UP, CHEVRON_LEFT, CHEVRON_RIGHT,
        COLLAPSE, EXPAND_RAIL, EXPAND,
        INFO, WARN, SPINNER, SEND, STAR, CHECK, PAUSE, PLAY, DOT, CLOCK, RING, CIRCLE
    }

    private final Kind kind;
    private final int size;
    private final Color color;

    public NavIcon(Kind kind, int size, Color color) {
        this.kind = kind;
        this.size = size;
        this.color = color;
    }

    @Override
    public int getIconWidth() {
        return size;
    }

    @Override
    public int getIconHeight() {
        return size;
    }

    @Override
    public void paintIcon(Component c, Graphics g, int x, int y) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g2.translate(x, y);
        g2.scale(size / 24.0, size / 24.0);
        g2.setColor(color);
        g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        switch (kind) {
            case TASKS: // prototype: 2 hàng bo góc
                g2.draw(new RoundRectangle2D.Double(3, 4, 18, 6, 3, 3));
                g2.draw(new RoundRectangle2D.Double(3, 14, 18, 6, 3, 3));
                break;
            case MEMORY: // lucide database
                g2.draw(new Ellipse2D.Double(3, 2, 18, 6));
                SvgPath.stroke(g2, "M3 5V19A9 3 0 0 0 21 19V5");
                SvgPath.stroke(g2, "M3 12A9 3 0 0 0 21 12");
                break;
            case SETTINGS: // lucide settings
                SvgPath.stroke(g2,
                        "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z");
                g2.draw(new Ellipse2D.Double(9, 9, 6, 6));
                break;
            case MOON: // lucide moon
                SvgPath.stroke(g2, "M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z");
                break;
            case SUN: // lucide sun — từng path riêng (relative m không được nối)
                g2.draw(new Ellipse2D.Double(8, 8, 8, 8));
                SvgPath.stroke(g2, "M12 2v2");
                SvgPath.stroke(g2, "M12 20v2");
                SvgPath.stroke(g2, "m4.93 4.93 1.41 1.41");
                SvgPath.stroke(g2, "m17.66 17.66 1.41 1.41");
                SvgPath.stroke(g2, "M2 12h2");
                SvgPath.stroke(g2, "M20 12h2");
                SvgPath.stroke(g2, "m6.34 17.66-1.41 1.41");
                SvgPath.stroke(g2, "m19.07 4.93-1.41 1.41");
                break;
            case CHEVRON_DOWN:
                SvgPath.stroke(g2, "m6 9 6 6 6-6");
                break;
            case CHEVRON_UP:
                SvgPath.stroke(g2, "m18 15-6-6-6 6");
                break;
            case CHEVRON_LEFT:
                SvgPath.stroke(g2, "m15 18-6-6 6-6");
                break;
            case CHEVRON_RIGHT:
                SvgPath.stroke(g2, "m9 18 6-6-6-6");
                break;
            case COLLAPSE: // prototype panel-collapse
                SvgPath.stroke(g2, "M15 6l-6 6 6 6");
                SvgPath.stroke(g2, "M20 6v12");
                break;
            case EXPAND_RAIL:
                SvgPath.stroke(g2, "M9 6l6 6-6 6");
                SvgPath.stroke(g2, "M4 6v12");
                break;
            case EXPAND: // lucide maximize-2
                polyline(g2, 15, 3, 21, 3, 21, 9);
                polyline(g2, 9, 21, 3, 21, 3, 15);
                g2.draw(new Line2D.Double(21, 3, 14, 10));
                g2.draw(new Line2D.Double(3, 21, 10, 14));
                break;
            case INFO: // lucide info
                g2.draw(new Ellipse2D.Double(2, 2, 20, 20));
                SvgPath.stroke(g2, "M12 16v-4");
                SvgPath.stroke(g2, "M12 8h.01");
                break;
            case WARN: // lucide triangle-alert
                SvgPath.stroke(g2, "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3");
                SvgPath.stroke(g2, "M12 9v4");
                SvgPath.stroke(g2, "M12 17h.01");
                break;
            case SPINNER: // lucide loader-circle
                SvgPath.stroke(g2, "M21 12a9 9 0 1 1-6.219-8.56");
                break;
            case SEND: // lucide send
                SvgPath.stroke(g2,
                        "M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z");
                SvgPath.stroke(g2, "m21.854 2.147-10.94 10.939");
                break;
            case STAR: // prototype 4-point sparkle (cùng viewBox Lucide)
                SvgPath.stroke(g2, "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z");
                break;
            case CHECK: // lucide check
                SvgPath.stroke(g2, "M20 6 9 17l-5-5");
                break;
            case PAUSE: // lucide pause, fill như prototype
                g2.fill(new RoundRectangle2D.Double(14, 4, 4, 16, 2, 2));
                g2.fill(new RoundRectangle2D.Double(6, 4, 4, 16, 2, 2));
                break;
            case PLAY: // lucide play polygon, fill như prototype Start
                SvgPath.fill(g2, "M6 3 20 12 6 21 6 3z");
                break;
            case DOT: // chấm tròn đặc, to & nét hơn (legend/status) — tránh chấm tí hon khó nhìn
                g2.fill(new Ellipse2D.Double(5, 5, 14, 14));
                break;
            case CLOCK: // lucide clock
                g2.draw(new Ellipse2D.Double(2, 2, 20, 20));
                polyline(g2, 12, 6, 12, 12, 16, 14);
                break;
            case RING: // vòng + chấm giữa TO (kiểu radio đang chọn) → "bước đang chạy" rõ ràng
                g2.draw(new Ellipse2D.Double(2, 2, 20, 20));
                g2.fill(new Ellipse2D.Double(7, 7, 10, 10));
                break;
            case CIRCLE: // vòng tròn rỗng (bước chưa chạy)
                g2.draw(new Ellipse2D.Double(4, 4, 16, 16));
                break;
            default:
                break;
        }
        g2.dispose();
    }

    private static void polyline(Graphics2D g2, double... xy) {
        Path2D p = new Path2D.Double();
        p.moveTo(xy[0], xy[1]);
        for (int i = 2; i < xy.length; i += 2) {
            p.lineTo(xy[i], xy[i + 1]);
        }
        g2.draw(p);
    }
}
