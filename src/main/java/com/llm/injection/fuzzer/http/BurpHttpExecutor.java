package com.llm.injection.fuzzer.http;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.llm.injection.fuzzer.model.ResponseView;

/**
 * Cửa ra mạng duy nhất — mọi HTTP tới target đi qua đây, dùng Montoya
 * {@link Http}. Gửi đơn ({@code send}) hoặc song song ({@code sendAll}, cho Probe/fuzz_params).
 *
 * <p>Chữ ký Montoya 2025.5 đã kiểm chứng bằng {@code javap}. Phần map response → {@link ResponseView}
 * tách ra {@link #toResponseView} (thuần theo interface, test bằng mock).</p>
 */
public class BurpHttpExecutor {

    /** Trần thời gian một request tới target (ms): target mất kết nối / socket half-open → Montoya.sendRequest
     *  có thể treo rất lâu/vô hạn → cap để task không treo. Đủ rộng cho seed time-based (sleep tới ~10s). */
    private static final long SEND_TIMEOUT_MS = 45_000L;

    /** Pool daemon chạy send để áp timeout (Montoya không cho timeout per-call). Daemon → không chặn thoát JVM. */
    private final ExecutorService sendPool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "burp-send");
        t.setDaemon(true);
        return t;
    });

    private final Http http;
    private final RequestLog log; // nullable — không ghi nhật ký nếu null
    private volatile long minIntervalNanos; // rate limit (0 = không giới hạn)
    private long lastSendNanos;
    private volatile boolean csrfAuto = true; // auto-refresh CSRF token (chỉ tác động khi phát hiện param CSRF)

    public BurpHttpExecutor(Http http) {
        this(http, null);
    }

    public BurpHttpExecutor(Http http, RequestLog log) {
        this.http = Objects.requireNonNull(http, "http");
        this.log = log;
    }

    /** Đặt giới hạn tốc độ (req/s); ≤0 = tắt. Áp cho {@link #send} (ParallelDispatcher đi qua đây). */
    public void rateLimitPerSec(int rps) {
        this.minIntervalNanos = rps <= 0 ? 0L : 1_000_000_000L / rps;
    }

    /** Bật/tắt auto-refresh CSRF (mặc định bật; chỉ tác động khi request có param CSRF). */
    public void csrfAuto(boolean on) {
        this.csrfAuto = on;
    }

    /** Gửi một request qua Burp (tự refresh CSRF token nếu cần). Có trần thời gian → không treo khi target chết. */
    public HttpRequestResponse send(HttpRequest request) {
        HttpRequest toSend = maybeRefreshCsrf(request);
        throttle();
        HttpRequestResponse rr = sendWithTimeout(toSend);
        logEntry(toSend, rr);
        return rr;
    }

    /**
     * Gửi có giới hạn thời gian: Montoya {@code sendRequest} không có timeout per-call nên chạy trong pool
     * daemon + {@code get(timeout)}. Treo/lỗi → trả null ⇒ {@link #toResponseView} map thành unreadable.
     * Task không bị treo khi target mất kết nối.
     */
    private HttpRequestResponse sendWithTimeout(HttpRequest req) {
        Future<HttpRequestResponse> f = sendPool.submit(() -> http.sendRequest(req));
        try {
            return f.get(SEND_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            f.cancel(true);
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            f.cancel(true);
            return null;
        } catch (java.util.concurrent.ExecutionException e) {
            return null;
        }
    }

    /**
     * Endpoint stateful (form có CSRF token một-lần): GET lại chính URL để lấy token + session cookie
     * tươi rồi ghi đè vào request trước khi gửi. No-op nếu request không có param CSRF (đa số target).
     */
    private HttpRequest maybeRefreshCsrf(HttpRequest request) {
        if (!csrfAuto) {
            return request;
        }
        String csrfName = null;
        HttpParameterType csrfType = null;
        for (ParsedHttpParameter p : request.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) {
                continue; // cookie không phải token form
            }
            if (CsrfRefresher.isCsrfParamName(p.name())) {
                csrfName = p.name();
                csrfType = p.type();
                break;
            }
        }
        if (csrfName == null) {
            return request;
        }
        try {
            HttpResponse resp = http.sendRequest(request.withMethod("GET").withBody("")).response();
            if (resp == null) {
                return request;
            }
            HttpRequest out = request;
            String token = CsrfRefresher.extractToken(resp.bodyToString(), csrfName);
            if (!token.isEmpty()) {
                out = out.withParameter(HttpParameter.parameter(csrfName, token, csrfType));
            }
            List<Cookie> cookies = resp.cookies();
            if (cookies != null && !cookies.isEmpty()) {
                StringBuilder cs = new StringBuilder();
                for (Cookie c : cookies) {
                    if (cs.length() > 0) {
                        cs.append("; ");
                    }
                    cs.append(c.name()).append("=").append(c.value());
                }
                out = out.withHeader("Cookie", cs.toString());
            }
            return out;
        } catch (RuntimeException e) {
            return request;
        }
    }

    private synchronized void throttle() {
        if (minIntervalNanos <= 0) {
            return;
        }
        long now = System.nanoTime();
        long wait = lastSendNanos + minIntervalNanos - now;
        if (wait > 0) {
            try {
                Thread.sleep(wait / 1_000_000L, (int) (wait % 1_000_000L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        lastSendNanos = System.nanoTime();
    }

    /** Gửi song song nhiều request (Montoya tự tạo luồng) — dùng cho pha Probe. */
    public List<HttpRequestResponse> sendAll(List<HttpRequest> requests) {
        List<HttpRequestResponse> results = http.sendRequests(requests);
        for (int i = 0; i < results.size(); i++) {
            logEntry(i < requests.size() ? requests.get(i) : null, results.get(i));
        }
        return results;
    }

    private void logEntry(HttpRequest request, HttpRequestResponse rr) {
        if (log == null || request == null) {
            return;
        }
        int status = (rr != null && rr.hasResponse() && rr.response() != null)
                ? rr.response().statusCode() : 0;
        long elapsed = rr == null ? 0L : rr.timingData()
                .map(td -> td.timeBetweenRequestSentAndEndOfResponse().toMillis()).orElse(0L);
        try {
            log.record(request.method(), request.url(), status, elapsed, "");
        } catch (RuntimeException ignored) {
            // nhật ký là best-effort, không làm hỏng luồng gửi
        }
    }

    /** Gửi + map luôn sang {@link ResponseView} cho oracle. */
    public ResponseView sendAsView(HttpRequest request) {
        return toResponseView(send(request));
    }

    /** Gửi song song nhiều request + map sang {@link ResponseView} (cùng thứ tự). */
    public List<ResponseView> sendAllAsViews(List<HttpRequest> requests) {
        List<ResponseView> views = new java.util.ArrayList<>();
        for (HttpRequestResponse rr : sendAll(requests)) {
            views.add(toResponseView(rr));
        }
        return views;
    }

    /**
     * Map {@link HttpRequestResponse} của Montoya sang {@link ResponseView}. Không có response →
     * {@link ResponseView#unreadable()}. elapsedMs lấy từ {@code timingData}
     * ({@code timeBetweenRequestSentAndEndOfResponse}).
     */
    public static ResponseView toResponseView(HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse() || rr.response() == null) {
            return ResponseView.unreadable();
        }
        HttpResponse resp = rr.response();
        int status = resp.statusCode();
        String body = resp.bodyToString();
        int length = resp.body() != null ? resp.body().length() : (body == null ? 0 : body.length());
        String contentType = resp.headerValue("Content-Type");
        long elapsedMs = rr.timingData()
                .map(td -> td.timeBetweenRequestSentAndEndOfResponse().toMillis())
                .orElse(0L);
        if (status < 0) {
            return ResponseView.unreadable();
        }
        return ResponseView.readable(status, Math.max(0, length), Math.max(0L, elapsedMs),
                contentType == null ? "" : contentType, body == null ? "" : body);
    }
}
