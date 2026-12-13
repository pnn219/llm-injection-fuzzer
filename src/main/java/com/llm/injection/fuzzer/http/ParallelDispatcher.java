package com.llm.injection.fuzzer.http;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.util.CancellationToken;

/**
 * Gửi song song có kiểm soát: giới hạn số request đồng
 * thời + tôn trọng {@link CancellationToken}, <b>giữ nguyên thứ tự</b> kết quả. Mọi HTTP vẫn qua
 * {@link BurpHttpExecutor} (cửa mạng duy nhất).
 *
 * <p>Khác {@code BurpHttpExecutor.sendAllAsViews} (để Montoya tự lo luồng): lớp này chủ động bó số
 * luồng (tránh dội target) và cho hủy giữa chừng. Request bị hủy/không gửi → {@link ResponseView#unreadable()}.</p>
 */
public final class ParallelDispatcher {

    /** Trần thời gian cho cả lô (ms): target mất kết nối → Montoya.sendRequest có thể treo vô hạn trên
     *  socket half-open → cap để task không treo. Đủ rộng cho seed time-based (sleep ~4-10s, chạy song song). */
    private static final long BATCH_TIMEOUT_MS = 90_000L;

    private final BurpHttpExecutor executor;
    private final int maxConcurrency;

    public ParallelDispatcher(BurpHttpExecutor executor, int maxConcurrency) {
        this.executor = Objects.requireNonNull(executor, "executor");
        this.maxConcurrency = Math.max(1, maxConcurrency);
    }

    /** Gửi danh sách request, trả {@link ResponseView} cùng thứ tự; {@code cancel} nullable. */
    public List<ResponseView> dispatch(List<HttpRequest> requests, CancellationToken cancel) {
        if (requests == null || requests.isEmpty()) {
            return List.of();
        }
        int threads = Math.min(maxConcurrency, requests.size());
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<ResponseView>> futures = new ArrayList<>(requests.size());
            for (HttpRequest req : requests) {
                futures.add(pool.submit(() -> {
                    if (cancelled(cancel)) {
                        return ResponseView.unreadable();
                    }
                    return executor.sendAsView(req);
                }));
            }
            // Trần thời gian chung cho cả lô → target chết không làm treo vô hạn. Hết hạn/hủy → unreadable.
            long deadline = System.currentTimeMillis() + BATCH_TIMEOUT_MS;
            List<ResponseView> out = new ArrayList<>(requests.size());
            boolean timedOut = false;
            for (Future<ResponseView> f : futures) {
                out.add(await(f, cancel, deadline));
                if (!timedOut && System.currentTimeMillis() >= deadline) {
                    timedOut = true;
                }
            }
            return out;
        } finally {
            pool.shutdownNow(); // ngắt mọi worker còn treo (dù Montoya có thể bỏ qua interrupt)
        }
    }

    private static boolean cancelled(CancellationToken cancel) {
        return cancel != null && cancel.isCancelled();
    }

    /**
     * Chờ một future có giới hạn: poll 500ms/lần để phát hiện hủy (UI Stop) sớm và tôn trọng trần thời gian
     * chung {@code deadline}. Treo (target mất kết nối) / hủy / lỗi → {@link ResponseView#unreadable()} —
     * không chặn vô hạn. Future quá hạn bị {@code cancel(true)} để giải phóng.
     */
    private static ResponseView await(Future<ResponseView> f, CancellationToken cancel, long deadline) {
        while (true) {
            if (cancelled(cancel)) {
                f.cancel(true);
                return ResponseView.unreadable();
            }
            long remain = deadline - System.currentTimeMillis();
            if (remain <= 0) {
                f.cancel(true); // hết trần chung → không chờ nữa
                return ResponseView.unreadable();
            }
            try {
                return f.get(Math.min(remain, 500L), TimeUnit.MILLISECONDS);
            } catch (TimeoutException te) {
                // chưa xong trong nhịp poll → vòng lại (kiểm hủy + deadline)
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                f.cancel(true);
                return ResponseView.unreadable();
            } catch (ExecutionException e) {
                return ResponseView.unreadable();
            }
        }
    }
}
