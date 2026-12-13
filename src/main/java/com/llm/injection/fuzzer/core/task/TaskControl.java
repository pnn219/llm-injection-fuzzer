package com.llm.injection.fuzzer.core.task;

import java.util.ArrayList;
import java.util.List;

/**
 * Điều khiển một task đang chạy: <b>pause/resume</b> (chặn luồng giữa các pha) + <b>stop</b> (Finish) +
 * <b>guidance</b> (người dùng chèn chỉ dẫn giữa chừng) + <b>interactive approval</b> (duyệt từng bước).
 * Bền luồng. Controller gọi {@link #awaitIfPaused()}/{@link #drainGuidance()}/{@link #requestApproval};
 * UI gọi pause/resume/stop/addGuidance/approve/skip.
 */
public final class TaskControl {

    /** Quyết định của người dùng ở Interactive mode. */
    public enum Decision { APPROVE, SKIP }

    /** Kết quả một lần duyệt: quyết định + payload (có thể đã sửa). */
    public static final class Approval {
        private final Decision decision;
        private final String payload;

        Approval(Decision decision, String payload) {
            this.decision = decision;
            this.payload = payload;
        }

        public Decision decision() {
            return decision;
        }

        /** Payload (đã sửa nếu người dùng Edit); null nếu dùng nguyên gốc. */
        public String payload() {
            return payload;
        }
    }

    private volatile boolean paused;
    private volatile boolean stopped;
    private volatile boolean interactive;
    private volatile boolean awaitingBudget; // chạm trần → chờ user nâng budget / Finish
    private volatile com.llm.injection.fuzzer.util.CancellationToken cancellation; // nullable — Stop hủy request bay
    private volatile Thread worker; // nullable — luồng chạy task; Stop ngắt để thoát lời gọi LLM đang treo
    private BudgetGrant budgetGrant;          // !=null = user đã cấp thêm budget; controller đọc rồi reset

    /** Lượng budget user cấp thêm khi "Increase budget & continue" (mọi chiều có giới hạn). */
    public static final class BudgetGrant {
        private final int requests;
        private final long tokens;
        private final long timeMs;

        public BudgetGrant(int requests, long tokens, long timeMs) {
            this.requests = requests;
            this.tokens = tokens;
            this.timeMs = timeMs;
        }

        public int requests() {
            return requests;
        }

        public long tokens() {
            return tokens;
        }

        public long timeMs() {
            return timeMs;
        }
    }
    private final List<String> guidance = new ArrayList<>();  // mới thêm, chưa emit marker (drain 1 lần)
    private final List<String> standing = new ArrayList<>();   // chỉ thị đứng (tích luỹ, vào ctx mọi lượt)
    private Decision pendingDecision;
    private String pendingPayload;

    public synchronized void pause() {
        paused = true;
    }

    public synchronized void resume() {
        paused = false;
        notifyAll();
    }

    /**
     * Dừng hẳn (Finish) — gỡ chặn nếu đang pause, hủy request target đang bay, và ngắt luồng task để thoát
     * lời gọi LLM đang TREO (LLM không phản hồi). Nếu không ngắt, luồng kẹt trong HTTP send của LLM tới
     * tận timeout (tới 120s) nên Finish/Stop "bấm mà không ăn". Ngắt → HttpClient.send ném ngay, task thoát.
     */
    public synchronized void stop() {
        stopped = true;
        paused = false;
        if (cancellation != null) {
            cancellation.cancel(); // dispatcher poll 500ms → trả unreadable ngay; task thoát nhanh
        }
        if (worker != null) {
            worker.interrupt(); // phá lời gọi LLM đang chặn (reasoner) → vòng lặp thoát, không chờ timeout
        }
        notifyAll();
    }

    /** Nối cờ hủy (controller gọi lúc gắn control) — {@link #stop()} sẽ cancel để dừng request đang bay. */
    public void linkCancellation(com.llm.injection.fuzzer.util.CancellationToken c) {
        this.cancellation = c;
    }

    /**
     * Gắn luồng đang chạy task (controller gọi ở đầu {@code run()}; gỡ ở cuối). {@link #stop()} ngắt luồng
     * này để thoát lời gọi LLM treo. Gỡ ({@code null}) khi task xong để không ngắt nhầm luồng dùng lại (pool).
     */
    public void linkThread(Thread t) {
        this.worker = t;
    }

    public boolean isStopped() {
        return stopped;
    }

    public boolean isPaused() {
        return paused;
    }

    /** Chặn tới khi resume/stop nếu đang pause. Trả {@code true} nếu đã từng pause. */
    public synchronized boolean awaitIfPaused() {
        boolean was = paused;
        while (paused && !stopped) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return was;
            }
        }
        return was;
    }

    // --- Budget ceiling: tạm dừng chờ user nâng budget hoặc Finish ---

    public boolean isAwaitingBudget() {
        return awaitingBudget;
    }

    /**
     * Đặt cờ awaiting ngay (đồng bộ) để controller gọi trước khi emit event chạm-trần → UI render kịp thấy
     * cờ và hiện hộp "Increase budget & continue". Tránh race: nếu chỉ set bên trong {@link #awaitBudgetDecision}
     * (sau khi controller đã emit event) thì lần render do event đó thấy cờ=false → không hiện hộp; rồi luồng
     * chặn ở {@code wait()} không phát event nào nữa → hộp không bao giờ xuất hiện (user kẹt, không nâng được).
     */
    public synchronized void markAwaitingBudget() {
        awaitingBudget = true;
    }

    /**
     * Controller gọi khi chạm trần: chặn tới khi user nâng budget (→ trả {@link BudgetGrant} chạy tiếp)
     * hoặc Finish/stop (→ trả null, dừng → Report). Không "chạy tràn": task đứng chờ.
     */
    public synchronized BudgetGrant awaitBudgetDecision() {
        awaitingBudget = true;
        // Không reset budgetGrant ở đây: markAwaitingBudget() cho hộp hiện trước khi controller vào hàm này,
        // nên user có thể bấm "Increase" (→ grantBudget set grant + notifyAll) trước khi luồng tới đây. Nếu
        // null hoá grant ở đầu thì xoá mất quyết định đó → wait() kẹt vĩnh viễn (task không chạy tiếp dù đã nâng).
        // grant được tiêu thụ + null hoá ở cuối hàm; lần chạm trần kế đã sạch nên không dính grant cũ.
        while (budgetGrant == null && !stopped) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                awaitingBudget = false;
                return null;
            }
        }
        awaitingBudget = false;
        BudgetGrant g = stopped ? null : budgetGrant;
        budgetGrant = null;
        return g;
    }

    /** UI "Increase budget & continue": nâng budget (request/token/time) và chạy tiếp cùng task. */
    public synchronized void grantBudget(int extraRequests, long extraTokens, long extraTimeMs) {
        budgetGrant = new BudgetGrant(Math.max(0, extraRequests), Math.max(0, extraTokens),
                Math.max(0, extraTimeMs));
        notifyAll();
    }

    // --- Guidance ---

    public synchronized void addGuidance(String text) {
        if (text != null && !text.isBlank()) {
            guidance.add(text.trim());
            standing.add(text.trim()); // tích luỹ vào tập đứng
        }
    }

    /** Chỉ dẫn mới (chưa báo) để controller emit marker — lấy & xoá pending. null nếu không có. */
    public synchronized String drainGuidance() {
        if (guidance.isEmpty()) {
            return null;
        }
        String joined = String.join(" | ", guidance);
        guidance.clear();
        return joined;
    }

    /** Toàn bộ chỉ dẫn đứng hiện tại (cho ctx LLM + hiển thị UI); rỗng nếu không có. */
    public synchronized String standingGuidance() {
        return String.join(" | ", standing);
    }

    /** Gỡ toàn bộ chỉ dẫn đứng (UI: nút Clear). */
    public synchronized void clearGuidance() {
        guidance.clear();
        standing.clear();
    }

    // --- Interactive approval ---

    public void setInteractive(boolean v) {
        this.interactive = v;
    }

    public boolean isInteractive() {
        return interactive;
    }

    /** Controller gọi trước khi gửi payload (interactive). Chặn tới khi UI approve/skip/stop. */
    public synchronized Approval requestApproval() {
        pendingDecision = null;
        pendingPayload = null;
        while (pendingDecision == null && !stopped) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new Approval(Decision.SKIP, null);
            }
        }
        if (stopped && pendingDecision == null) {
            return new Approval(Decision.SKIP, null);
        }
        return new Approval(pendingDecision, pendingPayload);
    }

    /** UI: duyệt (dùng payload gốc). */
    public synchronized void approve() {
        pendingDecision = Decision.APPROVE;
        pendingPayload = null;
        notifyAll();
    }

    /** UI: duyệt với payload đã sửa. */
    public synchronized void approveEdited(String payload) {
        pendingDecision = Decision.APPROVE;
        pendingPayload = payload;
        notifyAll();
    }

    /** UI: bỏ qua bước này. */
    public synchronized void skip() {
        pendingDecision = Decision.SKIP;
        pendingPayload = null;
        notifyAll();
    }
}
