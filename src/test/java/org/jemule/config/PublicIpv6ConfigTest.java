package org.jemule.config;

import org.junit.jupiter.api.Test;

import java.util.HexFormat;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** publicIpv6, the address announced with the IPv6 extension of the LowID hole punch (#157). */
class PublicIpv6ConfigTest {

    static NatTraversalConfig read(String value) {
        Properties props = new Properties();
        props.setProperty("publicIpv6", value);
        return ServerConfig.fromProperties(props).natTraversal();
    }

    @Test
    void isEmptyByDefault() {
        assertEquals("", ServerConfig.DEFAULT.natTraversal().publicIpv6());
        assertNull(ServerConfig.DEFAULT.natTraversal().publicIpv6Address());
        assertEquals("", ServerConfig.fromProperties(new Properties()).toProperties().get("publicIpv6"));
        assertEquals("", new NatTraversalConfig(true, true, true, true).publicIpv6());
        assertEquals("", new NatTraversalConfig(true, true, true, true, null).publicIpv6());
    }

    @Test
    void isReadAndWritten() {
        Properties props = new Properties();
        props.setProperty("publicIpv6", " 2001:db8:1:2::3 ");
        ServerConfig config = ServerConfig.fromProperties(props);
        assertEquals("2001:db8:1:2::3", config.natTraversal().publicIpv6());
        assertArrayEquals(HexFormat.of().parseHex("20010db8000100020000000000000003"),
                config.natTraversal().publicIpv6Address());
        assertEquals("2001:db8:1:2::3", config.toProperties().get("publicIpv6"));
        Properties again = new Properties();
        config.toProperties().forEach(again::setProperty);
        assertEquals(config.natTraversal(), ServerConfig.fromProperties(again).natTraversal());
        assertEquals("2001:db8:1:2::3", config.withPort(4242).natTraversal().publicIpv6(), "kept by the with* methods");
    }

    @Test
    void anythingButAGlobalUnicastLiteralIsNotUsable() {
        ConfigParameter parameter = ConfigParameter.byKey("publicIpv6");
        assertSame(ConfigParameter.PUBLIC_IPV6, parameter);
        assertEquals(ConfigParameter.Scope.HOT, parameter.scope());
        assertEquals(ConfigParameter.Category.NAT, parameter.category());
        parameter.validate("");
        parameter.validate("  ");
        parameter.validate("2001:db8::1");
        parameter.validate("2A01:4F8::1");
        for (String bad : new String[]{"::", "::1", "fe80::1", "fd00::1", "ff02::1", "::ffff:192.0.2.1", "192.0.2.1",
                "localhost", "server.example.org", "[2001:db8::1]", "2001:db8::1%1", "2001:db8::1/64", "2001:db8"}) {
            assertThrows(IllegalArgumentException.class, () -> parameter.validate(bad), bad);
            assertNull(read(bad).publicIpv6Address(), bad); // from a file: ignored, the server still starts
            assertEquals(bad, read(bad).publicIpv6(), "still shown as written");
        }
    }
}
