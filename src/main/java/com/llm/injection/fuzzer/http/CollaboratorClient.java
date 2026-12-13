package com.llm.injection.fuzzer.http;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import burp.api.montoya.collaborator.Collaborator;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.InteractionType;
import com.llm.injection.fuzzer.core.oracle.OobInteraction;
import com.llm.injection.fuzzer.core.task.OobConfirmation;

/**
 * Bọc Burp Collaborator cho OOB SQLi.
 *
 * <p>Sinh probe (domain nhúng vào SQL) và <b>poll</b> interaction rồi quy đổi sang
 * {@link OobInteraction} cho {@code OutOfBandOracle}. Controller/ResponseAnalyzer thu
 * interaction ở đây; <b>oracle không tự poll</b>. Poll Collaborator là ngoại lệ mạng có kiểm soát
 * (không gửi tới target).</p>
 *
 * <p>Chữ ký Montoya 2025.5 đã kiểm chứng. Token tương quan = {@code InteractionId} của payload và của
 * interaction.</p>
 */
public final class CollaboratorClient implements OobConfirmation.OobChannel {

    private final burp.api.montoya.collaborator.CollaboratorClient client;

    public CollaboratorClient(burp.api.montoya.collaborator.CollaboratorClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /** Tạo client mới từ Montoya {@link Collaborator}. */
    public static CollaboratorClient create(Collaborator collaborator) {
        return new CollaboratorClient(collaborator.createClient());
    }

    /** Sinh một probe: domain để nhúng + token để khớp. */
    public CollaboratorProbe generateProbe() {
        CollaboratorPayload payload = client.generatePayload();
        return new CollaboratorProbe(payload.toString(), payload.id().toString());
    }

    /**
     * Poll toàn bộ interaction đã nhận và quy đổi sang {@link OobInteraction} (bỏ loại ngoài DNS/HTTP,
     * vd SMTP). {@code hasExfilData} = có {@code customData}.
     */
    public List<OobInteraction> poll() {
        List<OobInteraction> out = new ArrayList<>();
        for (Interaction it : client.getAllInteractions()) {
            OobInteraction.Kind kind = mapKind(it.type());
            if (kind == null) {
                continue;
            }
            String token = it.id().toString();
            if (it.customData().isPresent()) {
                out.add(OobInteraction.withExfil(token, kind));
            } else {
                out.add(OobInteraction.of(token, kind));
            }
        }
        return out;
    }

    private static OobInteraction.Kind mapKind(InteractionType type) {
        if (type == InteractionType.DNS) {
            return OobInteraction.Kind.DNS;
        }
        if (type == InteractionType.HTTP) {
            return OobInteraction.Kind.HTTP;
        }
        return null;
    }
}
