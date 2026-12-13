package com.llm.injection.fuzzer.core.oracle.sqli;

import java.util.List;
import java.util.regex.Pattern;

import com.llm.injection.fuzzer.core.oracle.Oracle;
import com.llm.injection.fuzzer.core.oracle.OracleContext;
import com.llm.injection.fuzzer.core.oracle.Verdict;
import com.llm.injection.fuzzer.model.ResponseView;
import com.llm.injection.fuzzer.model.Technique;
import com.llm.injection.fuzzer.model.VulnType;

/**
 * Oracle AUTH-bypass (login bypass) cho SQLi — tất định, không I/O.
 *
 * <p>Khác data-extraction (so khác biệt nội dung), auth-bypass có tín hiệu là <b>đăng nhập thành
 * công</b>: payload ở form login (vd {@code ' OR 1=1-- -}, {@code administrator'-- -}) khiến request
 * "thoát" khỏi trang login (không còn form mật khẩu / redirect rời login), trong khi payload đối chứng
 * (không bypass) vẫn ở lại trang login. Dùng <b>hình dạng trang</b> (có ô password hay không) làm tín
 * hiệu nên bền với statefulness — kích thước trang account có thể dao động giữa các vòng vẫn chốt được
 * (khác boolean oracle vốn đòi tái lập theo độ-tương-đồng).</p>
 *
 * <p>Chốt khi và chỉ khi: baseline + mọi response đọc được; mọi trigger ở trạng thái "đã đăng nhập"
 * (status 2xx/3xx, không chứa ô password, không chứa chữ ký lỗi SQL); mọi control vẫn "chưa đăng nhập"
 * — hoặc còn ô password (form HTML) hoặc bị từ chối xác thực 401/403 (API/JSON như Juice Shop
 * {@code /rest/user/login} trả {@code {"authentication":{"token":…}}} khi bypass, 401 khi không).
 * không nhận 5xx (query vỡ) hay 2xx bất kỳ làm control → tránh FP khi chỉ là differential lỗi cú pháp.
 * Trang-luôn-lỗi, cả hai cùng form, hay trigger lộ lỗi SQL đều không phải bằng chứng.</p>
 */
public final class AuthBypassOracle implements Oracle {

    /** Leg: trigger = payload bypass; control = payload không bypass (cùng tên leg với mapper boolean). */
    public static final String LEG_TRIGGER = "primary";
    public static final String LEG_CONTROL = "control";

    /** Nhận diện trang có form đăng nhập (ô password) → chưa đăng nhập. */
    private static final Pattern PASSWORD_FIELD = Pattern.compile(
            "(?is)<input[^>]*type\\s*=\\s*[\"']?password[\"']?");

    public static final String PROVEN = "AUTH_BYPASS_LOGIN_SUCCEEDED";
    public static final String UNREADABLE_BASELINE = "AUTH_UNREADABLE_BASELINE";
    public static final String INSUFFICIENT = "AUTH_INSUFFICIENT_RESPONSES";
    public static final String UNREADABLE = "AUTH_UNREADABLE_RESPONSE";
    public static final String TRIGGER_NOT_AUTHENTICATED = "AUTH_TRIGGER_NOT_AUTHENTICATED";
    public static final String CONTROL_NOT_LOGIN = "AUTH_CONTROL_NOT_LOGIN_PAGE";

    @Override
    public VulnType vulnType() {
        return VulnType.SQLI;
    }

    @Override
    public Technique technique() {
        return Technique.AUTH;
    }

    @Override
    public Verdict judge(OracleContext ctx) {
        ResponseView baseline = ctx.baseline();
        List<ResponseView> triggers = ctx.responses(LEG_TRIGGER);
        List<ResponseView> controls = ctx.responses(LEG_CONTROL);

        if (!readable(baseline)) {
            return Verdict.notProven(UNREADABLE_BASELINE);
        }
        if (triggers.isEmpty() || controls.isEmpty()) {
            return Verdict.notProven(INSUFFICIENT);
        }
        for (ResponseView v : triggers) {
            if (!readable(v)) {
                return Verdict.notProven(UNREADABLE);
            }
        }
        for (ResponseView v : controls) {
            if (!readable(v)) {
                return Verdict.notProven(UNREADABLE);
            }
        }
        // Mọi trigger: đã "thoát" trang login (đăng nhập thành công).
        for (ResponseView v : triggers) {
            if (!authenticated(v)) {
                return Verdict.notProven(TRIGGER_NOT_AUTHENTICATED);
            }
        }
        // Mọi control: vẫn chưa đăng nhập (còn form login HTML, hoặc 401/403 của API) → không bypass.
        for (ResponseView v : controls) {
            if (!stillUnauthenticated(v)) {
                return Verdict.notProven(CONTROL_NOT_LOGIN);
            }
        }
        return Verdict.proven(VulnType.SQLI, Technique.AUTH, PROVEN,
                List.of("AUTH_BYPASS", "trigger_authenticated", "control_on_login",
                        "rounds=" + triggers.size()));
    }

    /** "Đã đăng nhập": status 2xx/3xx, không còn form password, không chứa chữ ký lỗi SQL. */
    private static boolean authenticated(ResponseView v) {
        int s = v.statusCode();
        if (s < 200 || s >= 400) {
            return false;
        }
        String body = v.body() == null ? "" : v.body();
        if (PASSWORD_FIELD.matcher(body).find()) {
            return false; // vẫn hiện form login
        }
        return SqlErrorSignatures.firstMatch(body) == null; // lỗi SQL ≠ đăng nhập thành công
    }

    /**
     * "Chưa đăng nhập" (control không bypass): còn form login HTML (ô password) hoặc bị từ chối xác thực
     * ở tầng HTTP (401 Unauthorized / 403 Forbidden) — bao luồng API/JSON không có form (vd Juice Shop login
     * trả 401 khi điều kiện sai). Không nhận 5xx (query vỡ) hay 2xx bất kỳ → control phải là "vẫn bị chặn",
     * không phải "bị lỗi" hay "thành công khác" (giữ sound: proof = trigger-đăng-nhập vs control-bị-chặn).
     */
    private static boolean stillUnauthenticated(ResponseView v) {
        int s = v.statusCode();
        if (s == 401 || s == 403) {
            return true;
        }
        return isLoginPage(v);
    }

    /** Trang login HTML: còn ô password. */
    private static boolean isLoginPage(ResponseView v) {
        String body = v.body() == null ? "" : v.body();
        return PASSWORD_FIELD.matcher(body).find();
    }

    private static boolean readable(ResponseView v) {
        return v != null && v.readable();
    }
}
