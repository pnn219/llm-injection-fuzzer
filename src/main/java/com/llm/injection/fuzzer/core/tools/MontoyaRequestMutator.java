package com.llm.injection.fuzzer.core.tools;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.model.ParamLocation;
import com.llm.injection.fuzzer.model.ParamTarget;
import com.llm.injection.fuzzer.util.PayloadEncoder;

/**
 * Impl {@link RequestMutator} dùng Montoya ({@code withUpdatedParameters}/{@code withUpdatedHeader}).
 * Chữ ký đã kiểm chứng bằng {@code javap} (Montoya 2025.5). Factory tham số do Burp cấp lúc chạy nên
 * lớp này không unit-test headless (encode tách sang {@link PayloadEncoder}, test riêng).
 *
 * <p>Mã hóa payload theo vị trí ({@link PayloadEncoder}) để ký tự đặc biệt không phá request:
 * QUERY/BODY/COOKIE percent-encode, JSON escape chuỗi. Cờ {@code encodeValues} (mặc định bật) cho tắt
 * nếu bản Montoya tự encode (tránh double-encode — kiểm khi chạy thật).</p>
 */
public final class MontoyaRequestMutator implements RequestMutator {

    private final boolean encodeValues;

    public MontoyaRequestMutator() {
        this(true);
    }

    public MontoyaRequestMutator(boolean encodeValues) {
        this.encodeValues = encodeValues;
    }

    @Override
    public HttpRequest withPayload(HttpRequest base, ParamTarget target, String payload) {
        // Ngữ cảnh XML: body là XML + có phần tử <paramName> → tiêm thẳng vào phần tử + mã hóa XML entity
        // (WAF-bypass qua XML encoding; tổng quát cho mọi XML-body injection). Montoya param API không sửa
        // được phần tử XML (thêm param rác) nên phải thao tác body thô.
        HttpRequest xml = tryXmlInject(base, target, payload);
        if (xml != null) {
            return xml;
        }
        // SQLi break-out: nối payload sau giá trị gốc (vd category=Pets → Pets' AND 1=1-- -). Trước đây
        // thay toàn bộ giá trị → mất prefix (category='' ...) khiến AND-based boolean TRUE/FALSE cùng rỗng
        // (không differential). Seed + payload LLM đều kiểu break-out ('...) nên nối là đúng ngữ cảnh.
        String injected = target.originalValue().isEmpty() ? payload : target.originalValue() + payload;
        if (target.location() == ParamLocation.HEADER) {
            return base.withUpdatedHeader(target.paramName(), injected); // header: giá trị thô
        }
        String value = encodeValues ? PayloadEncoder.encode(target.location(), injected) : injected;
        HttpParameterType type = montoyaType(target.location());
        return base.withUpdatedParameters(HttpParameter.parameter(target.paramName(), value, type));
    }

    /**
     * Tiêm vào phần tử XML {@code <paramName>val</paramName>} trong body (nếu body là XML và có phần tử
     * đó): nối payload sau giá trị gốc rồi mã hóa toàn bộ payload thành XML entity → qua WAF chặn keyword.
     * Trả null nếu không phải ngữ cảnh XML (để dùng đường param thường). Tách static để test headless.
     */
    static HttpRequest tryXmlInject(HttpRequest base, ParamTarget target, String payload) {
        String body;
        try {
            body = base.bodyToString();
        } catch (RuntimeException e) {
            return null;
        }
        if (body == null || body.isEmpty()) {
            return null;
        }
        String lead = body.replaceFirst("^\\s+", "");
        if (!lead.startsWith("<")) {
            return null; // không phải XML/markup
        }
        String name = target.paramName();
        if (name == null || name.isEmpty()) {
            return null;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "(<\\s*" + java.util.regex.Pattern.quote(name) + "\\s*>)(.*?)(</\\s*"
                        + java.util.regex.Pattern.quote(name) + "\\s*>)",
                java.util.regex.Pattern.CASE_INSENSITIVE | java.util.regex.Pattern.DOTALL).matcher(body);
        if (!m.find()) {
            return null; // không có phần tử <paramName> → không phải XML injection
        }
        String orig = m.group(2); // giá trị hiện tại của phần tử (vd "1")
        String injected = orig + com.llm.injection.fuzzer.util.PayloadEncoder.xmlEntityEncode(payload);
        String newBody = body.substring(0, m.start(2)) + injected + body.substring(m.end(2));
        return base.withBody(newBody);
    }

    static HttpParameterType montoyaType(ParamLocation loc) {
        switch (loc) {
            case QUERY:
                return HttpParameterType.URL;
            case BODY:
                return HttpParameterType.BODY;
            case COOKIE:
                return HttpParameterType.COOKIE;
            case JSON:
                return HttpParameterType.JSON;
            case MULTIPART:
                return HttpParameterType.MULTIPART_ATTRIBUTE;
            default:
                return HttpParameterType.BODY;
        }
    }
}
