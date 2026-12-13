package com.llm.injection.fuzzer.report;

import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.model.ParamTarget;

/**
 * Xuất finding: HTML (chính, self-contained),
 * JSON (canonical, re-import memory/ablation), CSV (tóm tắt phẳng). Thuần, không I/O (trả chuỗi;
 * caller ghi file).
 *
 * <p>HTML escape mọi nội dung do server/payload điều khiển để báo cáo không bị vỡ/chèn script.</p>
 */
public final class ReportExporter {

    private final Gson gson = new GsonBuilder().setPrettyPrinting().create();

    /** Chọn format theo đuôi tên file (đúng logic nút Export): .html/.htm→HTML, .csv→CSV, còn lại→JSON. */
    public String render(List<Finding> findings, String filename, String title) {
        return render(findings, filename, title, null);
    }

    /**
     * Như trên nhưng kèm {@code scanMeta} (target, prompt, stop reason, requests/tokens/time…) để báo cáo
     * có nghĩa cả khi 0 finding — người dùng luôn có report (đã test gì, kết luận ra sao), không chỉ khi
     * tìm thấy lỗ hổng.
     */
    public String render(List<Finding> findings, String filename, String title,
            Map<String, String> scanMeta) {
        String n = filename == null ? "" : filename.toLowerCase(Locale.ROOT);
        if (n.endsWith(".html") || n.endsWith(".htm")) {
            return toHtml(findings, title, scanMeta);
        }
        if (n.endsWith(".csv")) {
            return toCsv(findings, scanMeta);
        }
        return toJson(findings, scanMeta);
    }

    /** JSON canonical: {tool, generatedAtEpochMs, findingCount, findings[]}. */
    public String toJson(List<Finding> findings) {
        return toJson(findings, null);
    }

    public String toJson(List<Finding> findings, Map<String, String> scanMeta) {
        JsonObject root = new JsonObject();
        root.addProperty("tool", "llm-injection-fuzzer");
        root.addProperty("generatedAtEpochMs", System.currentTimeMillis());
        root.addProperty("findingCount", findings.size());
        root.addProperty("vulnerable", !findings.isEmpty());
        if (scanMeta != null && !scanMeta.isEmpty()) {
            JsonObject scan = new JsonObject();
            for (Map.Entry<String, String> e : scanMeta.entrySet()) {
                scan.addProperty(e.getKey(), e.getValue());
            }
            root.add("scan", scan);
        }
        // Sắp xếp theo severity (Critical→High→…) để JSON khớp thứ tự HTML/CSV (nhất quán 3 định dạng export).
        root.add("findings", gson.toJsonTree(sortedBySeverity(findings)).getAsJsonArray());
        return gson.toJson(root);
    }

    /** CSV tóm tắt phẳng (không evidence lồng). */
    public String toCsv(List<Finding> findings) {
        return toCsv(findings, null);
    }

    public String toCsv(List<Finding> findings, Map<String, String> scanMeta) {
        StringBuilder sb = new StringBuilder();
        if (scanMeta != null) {
            for (Map.Entry<String, String> e : scanMeta.entrySet()) {
                sb.append("# ").append(e.getKey()).append(": ").append(e.getValue()).append('\n');
            }
            if (findings.isEmpty()) {
                sb.append("# result: no vulnerabilities confirmed\n");
            }
        }
        // technique = lớp tiêm (AUTH quy về boolean — xem Technique#injectionClass); impact tách riêng
        // (AUTH → "authentication bypass", còn lại rỗng) để CSV khớp taxonomy của HTML/UI.
        sb.append("vuln_type,technique,impact,dbms,severity,host,path,method,param,payload,reason,"
                + "signals,tactic,created_at\n");
        for (Finding f : sortedBySeverity(findings)) { // cùng thứ tự Critical→High→Medium→Low như HTML
            ParamTarget t = f.target();
            String impact = f.technique().impact();
            sb.append(csv(f.vulnType().name())).append(',')
                    .append(csv(f.technique().injectionClass().toUpperCase(Locale.ROOT))).append(',')
                    .append(csv(impact == null ? "" : impact)).append(',')
                    .append(csv(f.dbms().name())).append(',')
                    .append(csv(f.severity().name())).append(',')
                    .append(csv(t.host())).append(',')
                    .append(csv(t.path())).append(',')
                    .append(csv(t.method())).append(',')
                    .append(csv(t.paramName())).append(',')
                    .append(csv(f.payload().rendered())).append(',')
                    .append(csv(f.evidence().reasonCode())).append(',')
                    .append(csv(String.join("; ", f.evidence().signals()))).append(',')
                    .append(csv(f.tacticSteps() == null ? "" : String.join(" -> ", f.tacticSteps()))).append(',')
                    .append(csv(tsStr(f.createdAtEpochMs()))).append('\n');
        }
        return sb.toString();
    }

    /** HTML self-contained (inline CSS) — mỗi finding một khối. */
    public String toHtml(List<Finding> findings, String title) {
        return toHtml(findings, title, null);
    }

    public String toHtml(List<Finding> findings, String title, Map<String, String> scanMeta) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
                .append("<title>").append(esc(title)).append("</title><style>")
                .append(":root{--bg:#f8fafc;--card:#fff;--ink:#1f2937;--mut:#6b7280;--line:#e5e7eb;--accent:#b45309}")
                .append("*{box-sizing:border-box}body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;"
                        + "background:var(--bg);color:var(--ink);line-height:1.5}")
                .append(".wrap{max-width:980px;margin:0 auto;padding:24px}")
                .append("header{border-bottom:2px solid var(--line);padding-bottom:12px;margin-bottom:16px}")
                .append("h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);font-size:13px}")
                .append("h2{font-size:15px;margin:20px 0 8px}")
                .append("table{border-collapse:collapse;width:100%;font-size:13px}")
                .append("td,th{border-top:1px solid var(--line);padding:6px 8px;vertical-align:top;text-align:left}")
                .append("thead th{background:#f3f4f6;font-weight:600;border-top:none;white-space:nowrap}")
                .append("tbody tr:nth-child(even){background:#fcfcfd}")
                .append(".f{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin:12px 0}")
                .append(".f h3{margin:0 0 8px;font-size:15px}.f .tt{color:var(--accent);font-weight:600}")
                .append(".badge{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;color:#fff}")
                .append(".sev-CRITICAL{background:#dc2626}.sev-HIGH{background:#ea580c}.sev-MEDIUM{background:#d97706}"
                        + ".sev-LOW{background:#2563eb}.sev-INFO{background:#64748b}.sev-UNKNOWN{background:#6b7280}")
                .append(".chip{display:inline-block;font-size:12px;background:#eef2ff;color:#3730a3;"
                        + "border:1px solid #e0e7ff;border-radius:999px;padding:2px 8px;margin:2px 4px 2px 0}")
                .append(".none{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:10px;padding:14px;color:#15803d}")
                .append("code{background:#f3f4f6;padding:1px 5px;border-radius:4px;word-break:break-all;font-family:Consolas,monospace}")
                .append("footer{margin-top:24px;padding-top:12px;border-top:1px solid var(--line);color:var(--mut);font-size:12px}")
                .append("@media print{body{background:#fff}.f{break-inside:avoid}}")
                .append("</style></head><body><div class=\"wrap\">");
        sb.append("<header><h1>").append(esc(title)).append("</h1><div class=\"sub\"><b>")
                .append(findings.size()).append("</b> confirmed finding(s) | generated ").append(esc(nowStr()))
                .append("</div></header>");
        // Scan summary (luôn có — kể cả 0 finding): target/prompt/stop reason/ngân sách đã dùng.
        if (scanMeta != null && !scanMeta.isEmpty()) {
            sb.append("<h2>Scan summary</h2><table>");
            for (Map.Entry<String, String> e : scanMeta.entrySet()) {
                row(sb, e.getKey(), e.getValue());
            }
            sb.append("</table>");
        }
        if (findings.isEmpty()) {
            sb.append("<div class=\"none\">✔ No SQL injection confirmed by the oracle for the tested "
                    + "parameter(s). Note: \"not confirmed\" is not proof of safety - deeper manual testing "
                    + "or a higher budget may still reveal issues.</div>");
        } else {
            sb.append("<h2>Breakdown</h2>");
            sb.append("<div style=\"margin:4px 0\">Severity: ").append(countChips(countBy(findings, "sev"), true)).append("</div>");
            sb.append("<div style=\"margin:4px 0\">Technique: ").append(countChips(countBy(findings, "tech"), false)).append("</div>");
            sb.append("<div style=\"margin:4px 0\">DBMS: ").append(countChips(countBy(findings, "dbms"), false)).append("</div>");
            java.util.List<Finding> sorted = sortedBySeverity(findings);
            // Bảng liệt kê bug — sắp xếp Critical → High → Medium → Low; mỗi dòng 1 finding (quét nhanh).
            sb.append("<h2>Findings</h2>");
            sb.append("<table><thead><tr><th>#</th><th>Severity</th><th>Type</th><th>Parameter</th>"
                    + "<th>DBMS</th><th>Payload</th><th>Evidence</th></tr></thead><tbody>");
            int r = 1;
            for (Finding f : sorted) {
                ParamTarget tt = f.target();
                String sv = f.severity().name();
                sb.append("<tr><td>").append(r++).append("</td>")
                        .append("<td><span class=\"badge sev-").append(sevClass(sv)).append("\">")
                        .append(esc(sv)).append("</span></td>")
                        .append("<td>").append(esc(f.technique().findingLabel())).append(" SQLi</td>")
                        .append("<td>").append(esc(tt.paramName())).append("</td>")
                        .append("<td>").append(esc(f.dbms().name())).append("</td>")
                        .append("<td><code>").append(esc(f.payload().rendered())).append("</code></td>")
                        .append("<td>").append(esc(f.evidence().reasonCode())).append("</td></tr>");
            }
            sb.append("</tbody></table>");
            // Chi tiết từng bug (đầy đủ: Impact/Target/Tactic/Detected at) — cùng thứ tự severity.
            sb.append("<h2>Finding details</h2>");
            int i = 1;
            for (Finding f : sorted) {
                ParamTarget t = f.target();
                String sev = f.severity().name();
                sb.append("<div class=\"f\"><h3>#").append(i++).append(" <span class=\"tt\">")
                        .append(esc(f.technique().findingLabel())).append(" SQLi</span> - ")
                        .append(esc(t.paramName()))
                        .append(" <span class=\"badge sev-").append(sevClass(sev)).append("\">")
                        .append(esc(sev)).append("</span></h3><table>");
                row(sb, "Vuln type", f.vulnType().name());
                row(sb, "Technique", f.technique().findingLabel()
                        + " (" + f.technique().injectionClass().toUpperCase(Locale.ROOT) + ")");
                String impact = f.technique().impact();
                if (impact != null && !impact.isEmpty()) {
                    row(sb, "Impact", impact);
                }
                row(sb, "DBMS", f.dbms().name());
                row(sb, "Target", t.method() + " " + t.host() + t.path()
                        + " [" + t.paramName() + " / " + t.location().name().toLowerCase(Locale.ROOT)
                        + " / " + t.paramType().name().toLowerCase(Locale.ROOT) + "]");
                rowCode(sb, "Payload", f.payload().rendered());
                row(sb, "Evidence", f.evidence().reasonCode()
                        + (f.evidence().signals().isEmpty() ? "" : " - " + String.join(", ", f.evidence().signals())));
                if (f.tacticSteps() != null && !f.tacticSteps().isEmpty()) {
                    row(sb, "Tactic", String.join(" → ", f.tacticSteps()));
                }
                if (f.createdAtEpochMs() > 0) {
                    row(sb, "Detected at", tsStr(f.createdAtEpochMs()));
                }
                sb.append("</table></div>");
            }
        }
        sb.append("<footer>Generated by llm-injection-fuzzer | ").append(esc(nowStr())).append("</footer>");
        sb.append("</div></body></html>");
        return sb.toString();
    }

    private static String nowStr() {
        return tsStr(System.currentTimeMillis());
    }

    private static String tsStr(long epochMs) {
        return java.time.Instant.ofEpochMilli(epochMs).atZone(java.time.ZoneId.systemDefault())
                .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
    }

    private static int sevRank(String s) {
        switch (s) {
            case "CRITICAL": return 0;
            case "HIGH": return 1;
            case "MEDIUM": return 2;
            case "LOW": return 3;
            case "INFO": return 4;   // mức thấp nhất của Severity enum (sau LOW)
            default: return 5;       // không rõ
        }
    }

    /** Sắp xếp Critical → High → Medium → Low → (khác), trong cùng mức thì theo kỹ thuật. Dùng chung HTML+CSV. */
    private static java.util.List<Finding> sortedBySeverity(List<Finding> findings) {
        java.util.List<Finding> out = new java.util.ArrayList<>(findings);
        out.sort(java.util.Comparator
                .comparingInt((Finding f) -> sevRank(f.severity().name()))
                .thenComparing(f -> f.technique().findingLabel()));
        return out;
    }

    private static String sevClass(String s) {
        switch (s) {
            case "CRITICAL":
            case "HIGH":
            case "MEDIUM":
            case "LOW":
            case "INFO":
                return s;
            default:
                return "UNKNOWN";
        }
    }

    private static java.util.Map<String, Integer> countBy(List<Finding> fs, String key) {
        java.util.Map<String, Integer> m = new java.util.LinkedHashMap<>();
        for (Finding f : fs) {
            String k;
            if ("sev".equals(key)) {
                k = f.severity().name();
            } else if ("tech".equals(key)) {
                k = f.technique().findingLabel();
            } else {
                k = f.dbms().name();
            }
            m.merge(k, 1, Integer::sum);
        }
        return m;
    }

    private static String countChips(java.util.Map<String, Integer> counts, boolean severity) {
        StringBuilder b = new StringBuilder();
        for (java.util.Map.Entry<String, Integer> e : counts.entrySet()) {
            if (severity) {
                b.append("<span class=\"badge sev-").append(sevClass(e.getKey()))
                        .append("\" style=\"margin-right:6px\">")
                        .append(esc(e.getKey())).append(' ').append(e.getValue()).append("</span>");
            } else {
                b.append("<span class=\"chip\">").append(esc(e.getKey())).append(" | ")
                        .append(e.getValue()).append("</span>");
            }
        }
        return b.toString();
    }

    private static void row(StringBuilder sb, String k, String v) {
        sb.append("<tr><td><b>").append(esc(k)).append("</b></td><td>").append(esc(v)).append("</td></tr>");
    }

    private static void rowCode(StringBuilder sb, String k, String v) {
        sb.append("<tr><td><b>").append(esc(k)).append("</b></td><td><code>")
                .append(esc(v)).append("</code></td></tr>");
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String csv(String s) {
        if (s == null) {
            return "";
        }
        String v = s.replace("\"", "\"\"");
        return "\"" + v + "\"";
    }
}
