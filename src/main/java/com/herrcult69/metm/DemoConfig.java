package com.herrcult69.metm;

import java.util.Map;

/**
 * Where the demo programs get machine-specific addresses when no positional argument is given.
 * Bob's real address comes from the {@code METM_BOB_IP} environment variable (the run scripts
 * set it from each machine's {@code demo.conf}); with nothing set it falls back to loopback, so
 * a single-machine rehearsal works out of the box. Nothing machine-specific is hardcoded here.
 */
final class DemoConfig {
    static final String BOB_IP_ENV = "METM_BOB_IP";
    static final String LOOPBACK = "127.0.0.1";

    private DemoConfig() {
    }

    /** Bob's real address from the process environment, or loopback. */
    static String bobHost() {
        return bobHost(System.getenv());
    }

    /** Bob's real address from {@code env}, or loopback when unset or blank. */
    static String bobHost(Map<String, String> env) {
        String value = env.get(BOB_IP_ENV);
        return value == null || value.isBlank() ? LOOPBACK : value.trim();
    }
}
