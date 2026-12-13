package com.llm.injection.fuzzer.memory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.google.gson.Gson;
import com.llm.injection.fuzzer.model.Dbms;
import com.llm.injection.fuzzer.model.Finding;
import com.llm.injection.fuzzer.model.ParamLocation;
import com.llm.injection.fuzzer.model.ParamType;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Lưu trữ SQLite code-enforced — hai bảng {@code signature} + {@code finding},
 * bền qua restart Burp. Giữ một {@link Connection} (desktop một người dùng).
 *
 * <p>Bảng {@code signature} lưu thành phần thô + {@code sig_hash} (khóa). Bảng {@code finding} lưu
 * cột feature để recall gần đúng ({@code vuln_type/dbms/technique}) + {@code finding_json} (gson) để
 * round-trip đầy đủ {@link Finding}. Không phải tool LLM; chỉ controller gọi.</p>
 */
public final class SqliteStore implements AutoCloseable {

    private static final int SCHEMA_VERSION = 1;

    private final Connection conn;
    private final Gson gson = new Gson();

    private SqliteStore(Connection conn) {
        this.conn = conn;
    }

    /** Mở store tại một JDBC url (vd {@code jdbc:sqlite:/path/kb.db} hoặc {@code jdbc:sqlite::memory:}). */
    public static SqliteStore open(String jdbcUrl) {
        try {
            Connection c = connect(jdbcUrl);
            SqliteStore store = new SqliteStore(c);
            store.init();
            return store;
        } catch (SQLException e) {
            throw new SqliteStoreException("open failed: " + jdbcUrl, e);
        }
    }

    /**
     * Kết nối sqlite. Trong Burp, extension nạp bằng classloader con nên {@link DriverManager} (quét
     * driver qua {@code ServiceLoader} theo classloader của caller) không thấy {@code sqlite-jdbc} dù
     * đã bundle trong fat-jar ("No suitable driver found"). Gọi thẳng driver {@code org.sqlite.JDBC}
     * (lớp public, cùng classloader) để chắc chắn — áp dụng cho cả file lẫn {@code :memory:}.
     */
    private static Connection connect(String jdbcUrl) throws SQLException {
        Connection c = new org.sqlite.JDBC().connect(jdbcUrl, new java.util.Properties());
        if (c == null) {
            throw new SQLException("sqlite driver rejected url: " + jdbcUrl);
        }
        return c;
    }

    private void init() {
        try (Statement st = conn.createStatement()) {
            st.execute("PRAGMA foreign_keys = ON");
            // Nhiều task chạy song song dùng chung một Connection → đã tuần tự hóa ở tầng Java (mọi method
            // public của store là synchronized). busy_timeout + WAL là phòng thủ tầng DB phòng khi vẫn còn
            // tranh chấp (tránh ném "database is locked" ngay lập tức).
            st.execute("PRAGMA busy_timeout = 5000");
            try {
                st.execute("PRAGMA journal_mode = WAL");
            } catch (SQLException ignored) {
                // :memory: hoặc FS không hỗ trợ WAL → giữ journal mặc định (vẫn đúng, chỉ kém đồng thời hơn)
            }
            st.execute("CREATE TABLE IF NOT EXISTS signature ("
                    + "sig_hash TEXT PRIMARY KEY,"
                    + "host TEXT NOT NULL, path TEXT NOT NULL, method TEXT NOT NULL,"
                    + "param_name TEXT NOT NULL, param_loc TEXT NOT NULL, param_type TEXT NOT NULL,"
                    + "resp_fp TEXT NOT NULL)");
            st.execute("CREATE TABLE IF NOT EXISTS finding ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    + "sig_hash TEXT NOT NULL,"
                    + "vuln_type TEXT NOT NULL, dbms TEXT NOT NULL, technique TEXT NOT NULL,"
                    + "outcome TEXT NOT NULL, recorded_at INTEGER NOT NULL,"
                    + "hits INTEGER NOT NULL DEFAULT 1,"
                    + "finding_json TEXT NOT NULL,"
                    + "FOREIGN KEY(sig_hash) REFERENCES signature(sig_hash))");
            // Migration DB cũ (schema v1 chưa có cột hits): thêm cột nếu thiếu.
            try {
                st.execute("ALTER TABLE finding ADD COLUMN hits INTEGER NOT NULL DEFAULT 1");
            } catch (SQLException ignored) {
                // cột đã tồn tại → bỏ qua
            }
            st.execute("CREATE INDEX IF NOT EXISTS idx_finding_sig ON finding(sig_hash)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_finding_feature "
                    + "ON finding(vuln_type, dbms, technique)");
            // Insight pool (ExpeL/Reflexion): bài học ngôn ngữ do LLM tự đúc kết sau mỗi task, khoá theo
            // Ngữ cảnh PARAM (path|method|param|type — bỏ host) để tự học xuyên target. Tách khỏi finding
            // (finding = kết quả oracle; lesson = phản tư của LLM). dedup theo (ctx_key, text) → bump hits.
            st.execute("CREATE TABLE IF NOT EXISTS lesson ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    + "ctx_key TEXT NOT NULL, text TEXT NOT NULL, outcome TEXT NOT NULL,"
                    + "recorded_at INTEGER NOT NULL, hits INTEGER NOT NULL DEFAULT 1)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_lesson_ctx ON lesson(ctx_key)");
            // CURATION (ExpeL importance-counter + credit nối đất ORACLE): technique/dbms để khớp credit;
            // importance mới=2, ±1 theo verdict oracle (reinforce/demote), về 0 → PRUNE (xoá insight sai).
            for (String col : new String[] {
                    "ALTER TABLE lesson ADD COLUMN technique TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE lesson ADD COLUMN dbms TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE lesson ADD COLUMN importance INTEGER NOT NULL DEFAULT 2"}) {
                try {
                    st.execute(col);
                } catch (SQLException ignored) {
                    // cột đã tồn tại (DB cũ đã migrate) → bỏ qua
                }
            }
            st.execute("PRAGMA user_version = " + SCHEMA_VERSION);
        } catch (SQLException e) {
            throw new SqliteStoreException("init schema failed", e);
        }
    }

    /** Thêm signature nếu chưa có (dedup theo sig_hash). */
    public synchronized void upsertSignature(ContextSignature sig) {
        Objects.requireNonNull(sig, "sig");
        String sql = "INSERT OR IGNORE INTO signature"
                + "(sig_hash, host, path, method, param_name, param_loc, param_type, resp_fp)"
                + " VALUES (?,?,?,?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sig.sigHash());
            ps.setString(2, sig.host());
            ps.setString(3, sig.path());
            ps.setString(4, sig.method());
            ps.setString(5, sig.paramName());
            ps.setString(6, sig.paramLoc().name());
            ps.setString(7, sig.paramType().name());
            ps.setString(8, sig.respFp());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("upsertSignature failed", e);
        }
    }

    public synchronized Optional<ContextSignature> findSignature(String sigHash) {
        String sql = "SELECT host, path, method, param_name, param_loc, param_type, resp_fp"
                + " FROM signature WHERE sig_hash = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sigHash);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(ContextSignature.ofRaw(
                        rs.getString("host"), rs.getString("path"), rs.getString("method"),
                        rs.getString("param_name"),
                        ParamLocation.valueOf(rs.getString("param_loc")),
                        ParamType.valueOf(rs.getString("param_type")),
                        rs.getString("resp_fp"), sigHash));
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("findSignature failed", e);
        }
    }

    /** Ghi một finding record (controller gọi khi oracle chốt). */
    public synchronized void insertFinding(FindingRecord rec) {
        Objects.requireNonNull(rec, "rec");
        Finding f = rec.finding();
        String sql = "INSERT INTO finding"
                + "(sig_hash, vuln_type, dbms, technique, outcome, recorded_at, hits, finding_json)"
                + " VALUES (?,?,?,?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, rec.sigHash());
            ps.setString(2, f.vulnType().name());
            ps.setString(3, f.dbms().name());
            ps.setString(4, f.technique().name());
            ps.setString(5, rec.outcome());
            ps.setLong(6, rec.recordedAtEpochMs());
            ps.setInt(7, rec.hits());
            ps.setString(8, gson.toJson(f));
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("insertFinding failed", e);
        }
    }

    /** Gặp lại mục tiêu đã có (cùng sig+technique): tăng hits + cập nhật last-seen. Trả hits mới (0 nếu không có). */
    public synchronized int bumpHit(String sigHash, Technique technique, long seenAtEpochMs) {
        String upd = "UPDATE finding SET hits = hits + 1, recorded_at = ?"
                + " WHERE sig_hash = ? AND technique = ?";
        try (PreparedStatement ps = conn.prepareStatement(upd)) {
            ps.setLong(1, seenAtEpochMs);
            ps.setString(2, sigHash);
            ps.setString(3, technique.name());
            if (ps.executeUpdate() == 0) {
                return 0;
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("bumpHit failed", e);
        }
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT hits FROM finding WHERE sig_hash = ? AND technique = ?")) {
            ps.setString(1, sigHash);
            ps.setString(2, technique.name());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("bumpHit read failed", e);
        }
    }

    public synchronized List<FindingRecord> findingsForSig(String sigHash) {
        String sql = "SELECT sig_hash, outcome, recorded_at, hits, finding_json"
                + " FROM finding WHERE sig_hash = ? ORDER BY recorded_at";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sigHash);
            return readRecords(ps);
        } catch (SQLException e) {
            throw new SqliteStoreException("findingsForSig failed", e);
        }
    }

    /** Recall gần đúng v1: khớp đặc trưng vuln_type + dbms + technique. */
    public synchronized List<FindingRecord> findingsByFeature(VulnType vulnType, Dbms dbms, Technique technique) {
        String sql = "SELECT sig_hash, outcome, recorded_at, hits, finding_json FROM finding"
                + " WHERE vuln_type = ? AND dbms = ? AND technique = ? ORDER BY recorded_at";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, vulnType.name());
            ps.setString(2, dbms.name());
            ps.setString(3, technique.name());
            return readRecords(ps);
        } catch (SQLException e) {
            throw new SqliteStoreException("findingsByFeature failed", e);
        }
    }

    /**
     * Recall tổng quát (xuyên host) — JOIN signature để khớp path + method + param_name + param_type,
     * bỏ host + resp_fp. Nhờ vậy kinh nghiệm tích luỹ transfer qua các target khác host (vd mỗi lần lab
     * PortSwigger một subdomain khác). Mới nhất trước. Lọc confirmed/negative do tầng trên quyết.
     */
    public synchronized List<FindingRecord> findingsForParamContext(String path, String method, String paramName,
            String paramType) {
        String sql = "SELECT f.sig_hash, f.outcome, f.recorded_at, f.hits, f.finding_json"
                + " FROM finding f JOIN signature s ON f.sig_hash = s.sig_hash"
                + " WHERE s.path = ? AND s.method = ? AND s.param_name = ? AND s.param_type = ?"
                + " ORDER BY f.recorded_at DESC";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, path);
            ps.setString(2, method);
            ps.setString(3, paramName);
            ps.setString(4, paramType);
            return readRecords(ps);
        } catch (SQLException e) {
            throw new SqliteStoreException("findingsForParamContext failed", e);
        }
    }

    /**
     * Ghi một INSIGHT (bài học LLM tự đúc kết) cho ngữ cảnh param {@code ctxKey}. Dedup theo (ctx_key,
     * text): đã có → bump hits + last-seen (càng tái lập càng tin); mới → insert. Trả {@code true} nếu ghi mới.
     */
    public synchronized boolean insertLesson(String ctxKey, String text, String outcome, String technique,
            String dbms, long nowEpochMs) {
        // Dedup (ctx_key, text): tái lập = AGREE (ExpGraph) → bump hits + importance (càng lặp càng tin).
        String upd = "UPDATE lesson SET hits = hits + 1, importance = importance + 1,"
                + " recorded_at = ?, outcome = ? WHERE ctx_key = ? AND text = ?";
        try (PreparedStatement ps = conn.prepareStatement(upd)) {
            ps.setLong(1, nowEpochMs);
            ps.setString(2, outcome);
            ps.setString(3, ctxKey);
            ps.setString(4, text);
            if (ps.executeUpdate() > 0) {
                return false; // đã có → đã bump (AGREE)
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("insertLesson update failed", e);
        }
        // Mới → importance=2 (ExpeL: insight mới bắt đầu ở 2).
        String ins = "INSERT INTO lesson(ctx_key, text, outcome, technique, dbms, recorded_at, hits, importance)"
                + " VALUES (?,?,?,?,?,?,1,2)";
        try (PreparedStatement ps = conn.prepareStatement(ins)) {
            ps.setString(1, ctxKey);
            ps.setString(2, text);
            ps.setString(3, outcome);
            ps.setString(4, technique == null ? "" : technique);
            ps.setString(5, dbms == null ? "" : dbms);
            ps.setLong(6, nowEpochMs);
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            throw new SqliteStoreException("insertLesson failed", e);
        }
    }

    /** Một insight (cho credit): id + text + outcome + technique/dbms nó khuyên + importance hiện tại. */
    public static final class Lesson {
        public final long id;
        public final String text;
        public final String outcome;
        public final String technique;
        public final String dbms;
        public final int importance;

        Lesson(long id, String text, String outcome, String technique, String dbms, int importance) {
            this.id = id;
            this.text = text;
            this.outcome = outcome;
            this.technique = technique;
            this.dbms = dbms;
            this.importance = importance;
        }
    }

    /** Recall insight có cấu trúc (id+technique+dbms) cho CREDIT — ưu tiên importance rồi recency. */
    public synchronized List<Lesson> recallLessonRefs(String ctxKey, int limit) {
        List<Lesson> out = new java.util.ArrayList<>();
        String sql = "SELECT id, text, outcome, technique, dbms, importance FROM lesson WHERE ctx_key = ?"
                + " ORDER BY importance DESC, recorded_at DESC LIMIT ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ctxKey);
            ps.setInt(2, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new Lesson(rs.getLong("id"), rs.getString("text"), rs.getString("outcome"),
                            rs.getString("technique"), rs.getString("dbms"), rs.getInt("importance")));
                }
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("recallLessonRefs failed", e);
        }
        return out;
    }

    /** CREDIT: insight dẫn tới oracle chốt → importance+1 (reinforce/AGREE). */
    public synchronized void reinforceLesson(long id, long nowEpochMs) {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE lesson SET importance = importance + 1, recorded_at = ? WHERE id = ?")) {
            ps.setLong(1, nowEpochMs);
            ps.setLong(2, id);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("reinforceLesson failed", e);
        }
    }

    /**
     * CONSOLIDATION (dedup cấu trúc — Human-Inspired/DimMem/GITM; không LLM/embedding → né timeout + khỏi
     * tune ngưỡng embedding). Chỉ chạy khi ctx > {@code threshold} insight (RecMem: giữ holding-area, gộp
     * muộn). Gộp các insight **success cùng (technique, dbms)**: giữ cái importance cao nhất (tie: mới nhất),
     * importance = min(tổng, 10), xoá còn lại. **không đụng failure** (guardrail quý — bảo vệ). Trả số đã xoá.
     */
    public synchronized int consolidateLessons(String ctxKey, int threshold) {
        int count;
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM lesson WHERE ctx_key = ?")) {
            ps.setString(1, ctxKey);
            try (ResultSet rs = ps.executeQuery()) {
                count = rs.next() ? rs.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("consolidate count failed", e);
        }
        if (count <= Math.max(1, threshold)) {
            return 0; // chưa phình → giữ nguyên (holding-area)
        }
        int removed = 0;
        try {
            List<String[]> groups = new java.util.ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT technique, dbms FROM lesson WHERE ctx_key = ? AND outcome = 'success'"
                            + " AND technique <> '' GROUP BY technique, dbms HAVING COUNT(*) > 1")) {
                ps.setString(1, ctxKey);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        groups.add(new String[] {rs.getString(1), rs.getString(2)});
                    }
                }
            }
            for (String[] g : groups) {
                long keeper = -1;
                int sum = 0;
                try (PreparedStatement ps = conn.prepareStatement(
                        "SELECT id, importance FROM lesson WHERE ctx_key = ? AND outcome = 'success'"
                                + " AND technique = ? AND dbms = ? ORDER BY importance DESC, recorded_at DESC")) {
                    ps.setString(1, ctxKey);
                    ps.setString(2, g[0]);
                    ps.setString(3, g[1]);
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            if (keeper < 0) {
                                keeper = rs.getLong("id"); // importance cao nhất = giữ
                            }
                            sum += rs.getInt("importance");
                        }
                    }
                }
                if (keeper < 0) {
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "UPDATE lesson SET importance = ? WHERE id = ?")) {
                    ps.setInt(1, Math.min(sum, 10)); // cộng dồn độ tin, cap 10 (phạt phình — ASG-si)
                    ps.setLong(2, keeper);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "DELETE FROM lesson WHERE ctx_key = ? AND outcome = 'success' AND technique = ?"
                                + " AND dbms = ? AND id <> ?")) {
                    ps.setString(1, ctxKey);
                    ps.setString(2, g[0]);
                    ps.setString(3, g[1]);
                    ps.setLong(4, keeper);
                    removed += ps.executeUpdate();
                }
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("consolidateLessons failed", e);
        }
        return removed;
    }

    /** CREDIT: insight bị oracle phủ nhận → importance−1; về ≤0 → PRUNE (xoá). Trả true nếu đã xoá. */
    public synchronized boolean demoteLesson(long id) {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE lesson SET importance = importance - 1 WHERE id = ?")) {
            ps.setLong(1, id);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("demoteLesson failed", e);
        }
        try (PreparedStatement ps = conn.prepareStatement(
                "DELETE FROM lesson WHERE id = ? AND importance <= 0")) {
            ps.setLong(1, id);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new SqliteStoreException("demoteLesson prune failed", e);
        }
    }

    /**
     * Recall insight cho ngữ cảnh param (khoá {@code ctxKey} host-free), ưu tiên tái lập nhiều (hits) rồi
     * mới nhất; mỗi dòng "(outcome) text". Giới hạn {@code limit} để không phình context.
     */
    public synchronized List<String> lessonsForParamContext(String ctxKey, int limit) {
        int cap = Math.max(1, limit);
        List<String> out = new java.util.ArrayList<>();
        // IMPORTANCE trước (ExpeL credit + Generative-Agents scoring: insight được oracle reinforce nổi lên,
        // bị demote chìm/biến mất), rồi RECENCY (MemCalib: thực tại hiện tại). Giữ cả success lẫn failure.
        String sql = "SELECT text, outcome FROM lesson WHERE ctx_key = ?"
                + " ORDER BY importance DESC, recorded_at DESC LIMIT ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ctxKey);
            ps.setInt(2, cap);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add("(" + rs.getString("outcome") + ") " + rs.getString("text"));
                }
            }
        } catch (SQLException e) {
            throw new SqliteStoreException("lessonsForParamContext failed", e);
        }
        // Đảm bảo luôn có ít nhất 1 bài học FAILURE nếu tồn tại (tri thức âm hay bị success lấn át) — chống
        // "misleading successful experience" (ExpeL): LLM cần thấy cả cái đã trượt để không lặp.
        boolean hasFailure = out.stream().anyMatch(s -> s.startsWith("(failure)"));
        if (!hasFailure) {
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT text FROM lesson WHERE ctx_key = ? AND outcome = 'failure'"
                            + " ORDER BY recorded_at DESC LIMIT 1")) {
                ps.setString(1, ctxKey);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        if (out.size() >= cap && !out.isEmpty()) {
                            out.remove(out.size() - 1); // nhường chỗ cho tri thức âm
                        }
                        out.add("(failure) " + rs.getString("text"));
                    }
                }
            } catch (SQLException e) {
                throw new SqliteStoreException("lessonsForParamContext failure-fetch failed", e);
            }
        }
        return out;
    }

    /** Xóa finding cũ hơn {@code days} ngày (retention). Trả số dòng xóa. {@code days<=0} → không làm gì. */
    public synchronized int pruneOlderThan(int days) {
        if (days <= 0) {
            return 0;
        }
        long cutoff = System.currentTimeMillis() - days * 86_400_000L;
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM finding WHERE recorded_at < ?")) {
            ps.setLong(1, cutoff);
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("pruneOlderThan failed", e);
        }
    }

    /** Xóa (các) bản ghi theo cặp sig_hash + technique (UI Memory → Delete). Trả số dòng đã xóa. */
    public synchronized int deleteFinding(String sigHash, Technique technique) {
        String sql = "DELETE FROM finding WHERE sig_hash = ? AND technique = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sigHash);
            ps.setString(2, technique.name());
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new SqliteStoreException("deleteFinding failed", e);
        }
    }

    /** Xóa tất cả finding + insight pool (UI Memory → Clear all). Trả số dòng finding đã xóa. */
    public synchronized int deleteAllFindings() {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM finding")) {
            int n = ps.executeUpdate();
            try (PreparedStatement pl = conn.prepareStatement("DELETE FROM lesson")) {
                pl.executeUpdate();
            }
            return n;
        } catch (SQLException e) {
            throw new SqliteStoreException("deleteAllFindings failed", e);
        }
    }

    /** Mọi finding đã lưu (mới nhất trước) — cho UI Memory duyệt. */
    public synchronized List<FindingRecord> allFindings(int limit) {
        String sql = "SELECT sig_hash, outcome, recorded_at, hits, finding_json FROM finding"
                + " ORDER BY recorded_at DESC LIMIT ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit <= 0 ? 500 : limit);
            return readRecords(ps);
        } catch (SQLException e) {
            throw new SqliteStoreException("allFindings failed", e);
        }
    }

    private List<FindingRecord> readRecords(PreparedStatement ps) throws SQLException {
        List<FindingRecord> out = new ArrayList<>();
        try (ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                Finding f = gson.fromJson(rs.getString("finding_json"), Finding.class);
                out.add(FindingRecord.of(rs.getString("sig_hash"), f, rs.getString("outcome"),
                        rs.getLong("recorded_at"), rs.getInt("hits")));
            }
        }
        return out;
    }

    @Override
    public synchronized void close() {
        try {
            conn.close();
        } catch (SQLException e) {
            throw new SqliteStoreException("close failed", e);
        }
    }

    /** Lỗi tầng store (unchecked) — controller xử lý/log. */
    public static final class SqliteStoreException extends RuntimeException {
        public SqliteStoreException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
