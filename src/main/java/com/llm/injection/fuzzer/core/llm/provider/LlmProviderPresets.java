package com.llm.injection.fuzzer.core.llm.provider;

import java.util.List;
import java.util.Locale;

/**
 * Danh mục preset nguồn LLM cho UI. Gồm nguồn native (OpenAI/Azure/Claude/Gemini) và
 * nguồn OpenAI-compatible bên-thứ-3/local (OpenRouter/Groq/Together/DeepSeek/Ollama) + Custom.
 *
 * <p>Endpoint là {@code baseUrl} đầy đủ (codec dùng thẳng). Model là gợi ý — người dùng chỉnh được.
 * Gemini nhúng model trong URL (codec không đặt model vào body).</p>
 */
public final class LlmProviderPresets {

    private LlmProviderPresets() {
    }

    private static final List<LlmProviderPreset> ALL = List.of(
            new LlmProviderPreset("OpenAI", "openai",
                    "https://api.openai.com/v1/chat/completions", "gpt-4o-mini",
                    "API key like sk-..."),
            new LlmProviderPreset("OpenRouter", "openrouter",
                    "https://openrouter.ai/api/v1/chat/completions", "openai/gpt-4o-mini",
                    "Key from openrouter.ai; model as vendor/model. HTTP-Referer/X-Title headers optional."),
            new LlmProviderPreset("Groq", "groq",
                    "https://api.groq.com/openai/v1/chat/completions", "llama-3.1-8b-instant",
                    "Key console.groq.com (OpenAI-compatible)."),
            new LlmProviderPreset("Together AI", "together",
                    "https://api.together.xyz/v1/chat/completions",
                    "meta-llama/Llama-3.3-70B-Instruct-Turbo", "Key api.together.ai."),
            new LlmProviderPreset("DeepSeek", "deepseek",
                    "https://api.deepseek.com/chat/completions", "deepseek-chat",
                    "Key platform.deepseek.com (OpenAI-compatible)."),
            new LlmProviderPreset("Ollama (local)", "ollama",
                    "http://localhost:11434/v1/chat/completions", "llama3.1",
                    "Runs locally; API key can be left blank."),
            new LlmProviderPreset("Azure OpenAI", "azure",
                    "https://YOUR-RESOURCE.openai.azure.com/openai/deployments/"
                            + "YOUR-DEPLOYMENT/chat/completions?api-version=2024-06-01",
                    "YOUR-DEPLOYMENT", "Replace RESOURCE/DEPLOYMENT; model = deployment name; api-key header."),
            new LlmProviderPreset("Anthropic (Claude)", "anthropic",
                    "https://api.anthropic.com/v1/messages", "claude-3-5-sonnet-20241022",
                    "Key console.anthropic.com (header x-api-key)."),
            new LlmProviderPreset("Google Gemini", "gemini",
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                            + "gemini-1.5-flash:generateContent", "gemini-1.5-flash",
                    "Key from aistudio.google.com; model is in the URL (:generateContent)."),
            new LlmProviderPreset("Custom (OpenAI-compatible)", "custom",
                    "https://api.example.com/v1/chat/completions", "model-id",
                    "Any OpenAI-compatible endpoint; paste the full /chat/completions URL."));

    public static List<LlmProviderPreset> all() {
        return ALL;
    }

    /** Preset theo {@code providerType} (không phân biệt hoa thường); mặc định phần tử đầu (OpenAI). */
    public static LlmProviderPreset byProviderType(String providerType) {
        String t = providerType == null ? "" : providerType.toLowerCase(Locale.ROOT);
        for (LlmProviderPreset p : ALL) {
            if (p.providerType().equals(t)) {
                return p;
            }
        }
        return ALL.get(0);
    }
}
