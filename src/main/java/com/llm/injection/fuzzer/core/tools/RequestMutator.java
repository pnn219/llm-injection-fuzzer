package com.llm.injection.fuzzer.core.tools;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.llm.injection.fuzzer.model.ParamTarget;

/**
 * Chèn payload vào tham số mục tiêu của một request nền → request mới (doc: RequestMutator cũ).
 *
 * <p>Interface để tool phụ thuộc trừu tượng → test headless được (impl Montoya dùng factory chỉ Burp
 * cấp lúc chạy). Impl thật: {@link MontoyaRequestMutator}.</p>
 *
 * <p>Ngữ nghĩa: payload kiểu <b>break-out</b> (vd {@code '...}) được nối sau {@code originalValue} của
 * tham số (SQLi thực tế), không thay toàn bộ giá trị.</p>
 */
public interface RequestMutator {

    HttpRequest withPayload(HttpRequest base, ParamTarget target, String payload);
}
