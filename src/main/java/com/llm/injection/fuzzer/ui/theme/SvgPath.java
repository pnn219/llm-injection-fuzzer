package com.llm.injection.fuzzer.ui.theme;

import java.awt.Graphics2D;
import java.awt.geom.Path2D;

/**
 * Parser SVG {@code path d} (viewBox 24) — W3C elliptical-arc. Dùng path Lucide/prototype,
 * không ước lượng tay (tránh icon lệch khi scale xuống 14px).
 */
final class SvgPath {

    private SvgPath() {
    }

    static Path2D parse(String d) {
        Path2D.Double path = new Path2D.Double(Path2D.WIND_NON_ZERO);
        Lexer lx = new Lexer(d);
        double cx = 0;
        double cy = 0;
        double sx = 0;
        double sy = 0;
        double lastCx = 0;
        double lastCy = 0;
        char cmd = 0;
        while (!lx.done()) {
            if (lx.command()) {
                cmd = lx.takeCommand();
            } else if (cmd == 0) {
                break;
            }
            boolean rel = cmd >= 'a';
            char op = Character.toUpperCase(cmd);
            switch (op) {
                case 'M': {
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x += cx;
                        y += cy;
                    }
                    path.moveTo(x, y);
                    cx = sx = x;
                    cy = sy = y;
                    cmd = rel ? 'l' : 'L';
                    break;
                }
                case 'L': {
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x += cx;
                        y += cy;
                    }
                    path.lineTo(x, y);
                    cx = x;
                    cy = y;
                    break;
                }
                case 'H': {
                    double x = lx.num();
                    if (rel) {
                        x += cx;
                    }
                    path.lineTo(x, cy);
                    cx = x;
                    break;
                }
                case 'V': {
                    double y = lx.num();
                    if (rel) {
                        y += cy;
                    }
                    path.lineTo(cx, y);
                    cy = y;
                    break;
                }
                case 'C': {
                    double x1 = lx.num();
                    double y1 = lx.num();
                    double x2 = lx.num();
                    double y2 = lx.num();
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x1 += cx;
                        y1 += cy;
                        x2 += cx;
                        y2 += cy;
                        x += cx;
                        y += cy;
                    }
                    path.curveTo(x1, y1, x2, y2, x, y);
                    lastCx = x2;
                    lastCy = y2;
                    cx = x;
                    cy = y;
                    break;
                }
                case 'S': {
                    double x2 = lx.num();
                    double y2 = lx.num();
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x2 += cx;
                        y2 += cy;
                        x += cx;
                        y += cy;
                    }
                    double x1 = 2 * cx - lastCx;
                    double y1 = 2 * cy - lastCy;
                    path.curveTo(x1, y1, x2, y2, x, y);
                    lastCx = x2;
                    lastCy = y2;
                    cx = x;
                    cy = y;
                    break;
                }
                case 'Q': {
                    double x1 = lx.num();
                    double y1 = lx.num();
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x1 += cx;
                        y1 += cy;
                        x += cx;
                        y += cy;
                    }
                    path.quadTo(x1, y1, x, y);
                    lastCx = x1;
                    lastCy = y1;
                    cx = x;
                    cy = y;
                    break;
                }
                case 'T': {
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x += cx;
                        y += cy;
                    }
                    double x1 = 2 * cx - lastCx;
                    double y1 = 2 * cy - lastCy;
                    path.quadTo(x1, y1, x, y);
                    lastCx = x1;
                    lastCy = y1;
                    cx = x;
                    cy = y;
                    break;
                }
                case 'A': {
                    double rx = lx.num();
                    double ry = lx.num();
                    double rot = lx.num();
                    boolean large = lx.flag();
                    boolean sweep = lx.flag();
                    double x = lx.num();
                    double y = lx.num();
                    if (rel) {
                        x += cx;
                        y += cy;
                    }
                    arcTo(path, cx, cy, rx, ry, rot, large, sweep, x, y);
                    cx = x;
                    cy = y;
                    lastCx = cx;
                    lastCy = cy;
                    break;
                }
                case 'Z':
                    path.closePath();
                    cx = sx;
                    cy = sy;
                    lastCx = cx;
                    lastCy = cy;
                    break;
                default:
                    return path;
            }
            if (op != 'C' && op != 'S' && op != 'Q' && op != 'T' && op != 'A') {
                lastCx = cx;
                lastCy = cy;
            }
        }
        return path;
    }

    static void stroke(Graphics2D g2, String d) {
        g2.draw(parse(d));
    }

    static void fill(Graphics2D g2, String d) {
        g2.fill(parse(d));
    }

    /** W3C SVG implnote F.6 — elliptical arc → cubic. */
    static void arcTo(Path2D path, double x1, double y1, double rx, double ry, double phiDeg,
            boolean large, boolean sweep, double x2, double y2) {
        rx = Math.abs(rx);
        ry = Math.abs(ry);
        if (rx < 1e-6 || ry < 1e-6) {
            path.lineTo(x2, y2);
            return;
        }
        double phi = Math.toRadians(phiDeg);
        double cos = Math.cos(phi);
        double sin = Math.sin(phi);
        double dx = (x1 - x2) / 2;
        double dy = (y1 - y2) / 2;
        double x1p = cos * dx + sin * dy;
        double y1p = -sin * dx + cos * dy;
        double lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
        if (lam > 1) {
            double s = Math.sqrt(lam);
            rx *= s;
            ry *= s;
        }
        double n = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
        double d = rx * rx * ry * ry - n;
        double coef = (large == sweep ? -1 : 1) * Math.sqrt(Math.max(0, d / n));
        double cxp = coef * (rx * y1p / ry);
        double cyp = coef * -(ry * x1p / rx);
        double cx = cos * cxp - sin * cyp + (x1 + x2) / 2;
        double cy = sin * cxp + cos * cyp + (y1 + y2) / 2;
        double ux = (x1p - cxp) / rx;
        double uy = (y1p - cyp) / ry;
        double vx = (-x1p - cxp) / rx;
        double vy = (-y1p - cyp) / ry;
        double theta1 = angle(1, 0, ux, uy);
        double dtheta = angle(ux, uy, vx, vy);
        if (!sweep && dtheta > 0) {
            dtheta -= 2 * Math.PI;
        }
        if (sweep && dtheta < 0) {
            dtheta += 2 * Math.PI;
        }
        int segs = Math.max(1, (int) Math.ceil(Math.abs(dtheta) / (Math.PI / 2)));
        double delta = dtheta / segs;
        double t = (4.0 / 3.0) * Math.tan(delta / 4);
        double a1 = theta1;
        for (int i = 0; i < segs; i++) {
            double a2 = a1 + delta;
            double e1x = cx + rx * (cos * Math.cos(a1) - sin * Math.sin(a1));
            double e1y = cy + ry * (sin * Math.cos(a1) + cos * Math.sin(a1));
            double e2x = cx + rx * (cos * Math.cos(a2) - sin * Math.sin(a2));
            double e2y = cy + ry * (sin * Math.cos(a2) + cos * Math.sin(a2));
            // d/dθ (ellipse): (-rx(cosφ sinθ + sinφ cosθ), ry(cosφ cosθ - sinφ sinθ))
            double t1x = -rx * (cos * Math.sin(a1) + sin * Math.cos(a1));
            double t1y = ry * (cos * Math.cos(a1) - sin * Math.sin(a1));
            double t2x = -rx * (cos * Math.sin(a2) + sin * Math.cos(a2));
            double t2y = ry * (cos * Math.cos(a2) - sin * Math.sin(a2));
            path.curveTo(e1x + t * t1x, e1y + t * t1y, e2x - t * t2x, e2y - t * t2y, e2x, e2y);
            a1 = a2;
        }
        java.awt.geom.Point2D cur = path.getCurrentPoint();
        if (cur == null || Math.hypot(cur.getX() - x2, cur.getY() - y2) > 0.05) {
            path.lineTo(x2, y2);
        }
    }

    private static double angle(double ux, double uy, double vx, double vy) {
        double dot = ux * vx + uy * vy;
        double len = Math.sqrt(ux * ux + uy * uy) * Math.sqrt(vx * vx + vy * vy);
        double a = Math.acos(Math.max(-1, Math.min(1, dot / len)));
        return ux * vy - uy * vx < 0 ? -a : a;
    }

    private static final class Lexer {
        private final String s;
        private int i;

        Lexer(String s) {
            this.s = s;
        }

        boolean done() {
            skip();
            return i >= s.length();
        }

        boolean command() {
            skip();
            return i < s.length() && Character.isLetter(s.charAt(i));
        }

        char takeCommand() {
            skip();
            return s.charAt(i++);
        }

        boolean flag() {
            skip();
            char c = s.charAt(i++);
            return c == '1';
        }

        double num() {
            skip();
            int start = i;
            if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
                i++;
            }
            while (i < s.length() && isDigit(s.charAt(i))) {
                i++;
            }
            if (i < s.length() && s.charAt(i) == '.') {
                i++;
                while (i < s.length() && isDigit(s.charAt(i))) {
                    i++;
                }
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
                    i++;
                }
                while (i < s.length() && isDigit(s.charAt(i))) {
                    i++;
                }
            }
            return Double.parseDouble(s.substring(start, i));
        }

        private void skip() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ',' || Character.isWhitespace(c)) {
                    i++;
                } else {
                    break;
                }
            }
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }
}
