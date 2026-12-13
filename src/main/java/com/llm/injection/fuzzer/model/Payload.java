package com.llm.injection.fuzzer.model;

import java.util.Map;
import java.util.Objects;

/**
 * Payload gửi đi — effective_payload = template_id + tham số đã điền, kèm chuỗi cụ thể
 * đã render và ngữ cảnh technique/DBMS.
 *
 * <p>Bất biến. Payload từ seed (Probe) có {@code templateId}/{@code template}/{@code params};
 * payload do LLM sinh (Adapt) có thể chỉ có {@code rendered}. {@code dbms} mặc định
 * {@link Dbms#UNKNOWN}.</p>
 */
public final class Payload {

    private final Technique technique;
    private final Dbms dbms;
    private final String templateId;
    private final String template;
    private final Map<String, String> params;
    private final String rendered;

    private Payload(Technique technique, Dbms dbms, String templateId, String template,
            Map<String, String> params, String rendered) {
        this.technique = Objects.requireNonNull(technique, "technique");
        this.dbms = dbms == null ? Dbms.UNKNOWN : dbms;
        this.templateId = templateId == null ? "" : templateId;
        this.template = template == null ? "" : template;
        this.params = Map.copyOf(params);
        this.rendered = requireNonBlank(rendered, "rendered");
    }

    /** Payload thích ứng (Adapt) — chỉ có chuỗi cụ thể, không template. */
    public static Payload adaptive(Technique technique, Dbms dbms, String rendered) {
        return new Payload(technique, dbms, "", "", Map.of(), rendered);
    }

    /** Payload từ seed template (Probe) — có template_id + tham số đã điền. */
    public static Payload fromTemplate(Technique technique, Dbms dbms, String templateId,
            String template, Map<String, String> params, String rendered) {
        return new Payload(technique, dbms, templateId, template, params, rendered);
    }

    public Technique technique() {
        return technique;
    }

    public Dbms dbms() {
        return dbms;
    }

    public String templateId() {
        return templateId;
    }

    public String template() {
        return template;
    }

    public Map<String, String> params() {
        return params;
    }

    /** Chuỗi payload cụ thể được gửi. */
    public String rendered() {
        return rendered;
    }

    private static String requireNonBlank(String value, String name) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(name + " must be non-empty");
        }
        return value;
    }
}
