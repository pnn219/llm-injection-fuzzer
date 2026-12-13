package com.llm.injection.fuzzer.core.controller;

/**
 * Tám pha của pipeline. Thứ tự: Recon → Select → Probe → Interpret → Adapt → Confirm →
 * Decide → Report. Vòng lặp chính Interpret → Adapt → Confirm.
 */
public enum Phase {
    RECON,
    SELECT,
    PROBE,
    INTERPRET,
    ADAPT,
    CONFIRM,
    DECIDE,
    REPORT
}
