package com.jadaptive.oauth.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

import org.junit.jupiter.api.Test;

class PromptingCertManagerTest {

    @Test
    void constructionDoesNotChangeJvmTlsOrSecurityDefaults() throws Exception {
        SSLContext defaultContext = SSLContext.getDefault();
        var defaultSocketFactory = HttpsURLConnection.getDefaultSSLSocketFactory();
        var defaultHostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier();
        String defaultAlgorithm = Security.getProperty("ssl.TrustManagerFactory.algorithm");
        Provider[] providers = Security.getProviders();

        TestCertManager manager = new TestCertManager(true, true, false);

        assertSame(defaultContext, SSLContext.getDefault());
        assertSame(defaultSocketFactory, HttpsURLConnection.getDefaultSSLSocketFactory());
        assertSame(defaultHostnameVerifier, HttpsURLConnection.getDefaultHostnameVerifier());
        assertEquals(defaultAlgorithm, Security.getProperty("ssl.TrustManagerFactory.algorithm"));
        assertEquals(List.of(providers), List.of(Security.getProviders()));
        assertEquals("HTTPS", manager.getSSLParameters().getEndpointIdentificationAlgorithm());
    }

    @Test
    void strictModeUsesPkixBeforePromptingAndPreservesPinAcceptance() throws Exception {
        CertificateMaterial material = certificate("valid", "127.0.0.1", "-1d", 30);
        TestCertManager manager = new TestCertManager(true, false, true);

        assertThrows(java.security.cert.CertificateException.class,
                () -> manager.checkServerTrusted(new X509Certificate[] { material.certificate() }, "RSA"));
        assertEquals(1, manager.promptCount);
        assertEquals(1, manager.rejectCount);

        TestCertManager accepting = new TestCertManager(true, true, true);
        accepting.checkServerTrusted(new X509Certificate[] { material.certificate() }, "RSA");
        assertEquals(1, accepting.promptCount);
        assertEquals(1, accepting.acceptCount);

        accepting.checkServerTrusted(new X509Certificate[] { material.certificate() }, "RSA");
        assertEquals(1, accepting.promptCount, "A previously accepted key should remain pinned");
    }

    @Test
    void rejectedExpiredCertificateThrowsOnToolkitAndBackgroundPaths() throws Exception {
        X509Certificate expired = certificate("expired", "127.0.0.1", "-30d", 1).certificate();

        TestCertManager toolkit = new TestCertManager(true, false, true);
        assertThrows(CertificateExpiredException.class,
                () -> toolkit.checkServerTrusted(new X509Certificate[] { expired }, "RSA"));
        assertEquals(1, toolkit.rejectCount);

        TestCertManager background = new TestCertManager(true, false, false);
        assertThrows(CertificateExpiredException.class,
                () -> background.checkServerTrusted(new X509Certificate[] { expired }, "RSA"));
        assertEquals(1, background.rejectCount);
        assertEquals(1, background.promptCount);
    }

    @Test
    void rejectedNotYetValidCertificateThrowsOnToolkitAndBackgroundPaths() throws Exception {
        X509Certificate future = certificate("future", "127.0.0.1", "+30d", 30).certificate();

        TestCertManager toolkit = new TestCertManager(true, false, true);
        assertThrows(CertificateNotYetValidException.class,
                () -> toolkit.checkServerTrusted(new X509Certificate[] { future }, "RSA"));
        assertEquals(1, toolkit.rejectCount);

        TestCertManager background = new TestCertManager(true, false, false);
        assertThrows(CertificateNotYetValidException.class,
                () -> background.checkServerTrusted(new X509Certificate[] { future }, "RSA"));
        assertEquals(1, background.rejectCount);
        assertEquals(1, background.promptCount);
    }

    @Test
    void httpClientRejectsPinnedCertificateForWrongEndpoint() throws Exception {
        try (TlsServer server = new TlsServer(certificate("wrong-host", "wrong.invalid", "-1d", 30))) {
            TestCertManager accepting = new TestCertManager(true, true, false);
            Http http = new Http.Builder().withUri("https://127.0.0.1:" + server.port())
                    .withDefaultClient(accepting).build();

            assertThrows(IOException.class, () -> http.get("/"));
            assertTrue(accepting.promptCount > 0, "The certificate acceptance flow should still run");
        }
    }

    @Test
    void httpClientAcceptsInteractivePinWhenEndpointNameMatches() throws Exception {
        try (TlsServer server = new TlsServer(certificate("matching-host", "127.0.0.1", "-1d", 30))) {
            TestCertManager accepting = new TestCertManager(true, true, false);
            Http http = new Http.Builder().withUri("https://127.0.0.1:" + server.port())
                    .withDefaultClient(accepting).build();

            assertEquals("secure", http.get("/"));
            assertEquals(1, accepting.promptCount);
            assertEquals(1, accepting.acceptCount);
        }
    }

    @Test
    void wildcardMatcherUsesHostAndOnlyMatchesLeftmostLabel() {
        TestCertManager manager = new TestCertManager(true, false, true);
        assertTrue(manager.matchHostname("api.example.test", "*.example.test"));
        assertFalse(manager.matchHostname("nested.api.example.test", "*.example.test"));
        assertFalse(manager.matchHostname("api.example.test", "*.example.invalid"));
    }

    private static CertificateMaterial certificate(String alias, String host, String startDate, int validityDays)
            throws Exception {
        Path store = Files.createTempFile("oauth-tls-", ".p12");
        Files.delete(store);
        List<String> command = new ArrayList<>(List.of(
                "keytool", "-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", "changeit",
                "-dname", "CN=" + host, "-validity", Integer.toString(validityDays), "-startdate", startDate,
                "-ext", host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+") ? "san=ip:" + host : "san=dns:" + host));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output;
        try (InputStream input = process.getInputStream()) {
            output = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        assertEquals(0, process.waitFor(), output);

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream input = Files.newInputStream(store)) {
            keyStore.load(input, "changeit".toCharArray());
        }
        Files.delete(store);
        return new CertificateMaterial((X509Certificate) keyStore.getCertificate(alias), keyStore);
    }

    private record CertificateMaterial(X509Certificate certificate, KeyStore keyStore) {
    }

    private static final class TlsServer implements AutoCloseable {
        private final SSLServerSocket server;
        private final Thread worker;

        TlsServer(CertificateMaterial material) throws Exception {
            KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagers.init(material.keyStore(), "changeit".toCharArray());
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keyManagers.getKeyManagers(), null, null);
            server = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
            worker = new Thread(this::serve, "tls-test-server");
            worker.setDaemon(true);
            worker.start();
        }

        int port() {
            return server.getLocalPort();
        }

        private void serve() {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5000);
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1))) {
                    String line;
                    while ((line = reader.readLine()) != null && !line.isEmpty()) {
                        // Read request headers.
                    }
                    byte[] body = "secure".getBytes(StandardCharsets.UTF_8);
                    OutputStream output = socket.getOutputStream();
                    output.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length
                            + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    output.write(body);
                    output.flush();
                }
            } catch (IOException ignored) {
                // Expected when hostname validation aborts the handshake.
            }
        }

        @Override
        public void close() throws Exception {
            server.close();
            worker.join(5000);
        }
    }

    private static final class TestCertManager extends PromptingCertManager {
        private final boolean promptResult;
        private final boolean toolkitThread;
        private final Set<String> accepted = new HashSet<>();
        private int promptCount;
        private int acceptCount;
        private int rejectCount;

        TestCertManager(boolean strict, boolean promptResult, boolean toolkitThread) {
            super(null, strict);
            this.promptResult = promptResult;
            this.toolkitThread = toolkitThread;
        }

        @Override
        public boolean isAccepted(String encodedKey) {
            return accepted.contains(encodedKey);
        }

        @Override
        public void accept(String encodedKey) {
            acceptCount++;
            accepted.add(encodedKey);
        }

        @Override
        public void reject(String encodedKey) {
            rejectCount++;
            accepted.remove(encodedKey);
        }

        @Override
        protected boolean isToolkitThread() {
            return toolkitThread;
        }

        @Override
        protected void runOnToolkitThread(Runnable runnable) {
            new Thread(runnable, "certificate-prompt-thread").start();
        }

        @Override
        public boolean promptForCertificate(PromptType alertType, String title, String content, String key,
                String hostname, String message) {
            promptCount++;
            return promptResult;
        }

        @Override
        public void save(String encodedKey) {
            accepted.add(encodedKey);
        }
    }
}