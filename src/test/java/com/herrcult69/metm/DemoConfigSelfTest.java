package com.herrcult69.metm;

import java.util.Map;

/**
 * Zero-dependency self-test for {@link DemoConfig}: where Alice and Trudy get Bob's address
 * when no positional argument is given. Run:
 * {@code java -cp target/classes:target/test-classes com.herrcult69.metm.DemoConfigSelfTest}
 */
public final class DemoConfigSelfTest {
    private static int failures = 0;

    public static void main(String[] args) {
        check("127.0.0.1".equals(DemoConfig.bobHost(Map.of())), "bob_host_defaults_to_loopback");
        check("10.0.0.7".equals(DemoConfig.bobHost(Map.of("METM_BOB_IP", "10.0.0.7"))),
                "bob_host_from_env");
        check("127.0.0.1".equals(DemoConfig.bobHost(Map.of("METM_BOB_IP", "  "))),
                "blank_env_falls_back_to_loopback");
        check("10.0.0.7".equals(DemoConfig.bobHost(Map.of("METM_BOB_IP", " 10.0.0.7 "))),
                "env_value_is_trimmed");
        if (failures > 0) {
            System.out.println(failures + " CHECK(S) FAILED");
            System.exit(1);
        }
        System.out.println("ALL CHECKS PASSED");
    }

    private static void check(boolean ok, String name) {
        System.out.println((ok ? "PASS  " : "FAIL  ") + name);
        if (!ok) {
            failures++;
        }
    }
}
