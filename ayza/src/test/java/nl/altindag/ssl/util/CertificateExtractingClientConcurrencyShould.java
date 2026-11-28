/*
 * Copyright 2019 Thunderberry.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package nl.altindag.ssl.util;

import org.junit.jupiter.api.Test;

import javax.net.ssl.X509ExtendedTrustManager;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that certificates captured while multiple connections are being made
 * concurrently are isolated per connection. The shared collector used by the
 * previous implementation mixed the certificate chains of the different services
 * together, causing earlier results to change when another request was in flight.
 */
class CertificateExtractingClientConcurrencyShould {

    @Test
    void eachConnectionCapturesItsCertificateChainInAnIsolatedContext() throws Exception {
        CertificateExtractingClient client = CertificateExtractingClient.builder()
                .withResolvedRootCa(false)
                .build();

        Method createCertificateCapturingContext = CertificateExtractingClient.class
                .getDeclaredMethod("createCertificateCapturingContext");
        createCertificateCapturingContext.setAccessible(true);

        int taskCount = 64;
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executorService = Executors.newFixedThreadPool(8);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        try {
            List<Future<?>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < taskCount; i++) {
                final String host = i % 2 == 0 ? "service-one" : "service-two";
                final X509Certificate certificate = new TestCertificate(host);
                futures.add(executorService.submit(() -> {
                    try {
                        start.await();

                        Object context = createCertificateCapturingContext.invoke(client);
                        @SuppressWarnings("unchecked")
                        Map<String, List<X509Certificate>> certificatesCollector = getCertificatesCollector(context);
                        X509ExtendedTrustManager trustManager = TrustManagerUtils.createCertificateCapturingTrustManager(certificatesCollector);
                        InetSocketAddress remoteSocketAddress = InetSocketAddress.createUnresolved(host, 443);
                        Socket socket = new Socket() {
                            @Override
                            public java.net.SocketAddress getRemoteSocketAddress() {
                                return remoteSocketAddress;
                            }
                        };

                        trustManager.checkServerTrusted(new X509Certificate[]{certificate}, "RSA", socket);

                        assertThat(certificatesCollector).hasSize(1);
                        assertThat(certificatesCollector).containsKey(host);
                        assertThat(certificatesCollector.get(host)).containsExactly(certificate);

                        // The snapshot returned for this connection must never contain
                        // certificates captured by another connection targeting the other service
                        X509Certificate certificateOfTheOtherService = new TestCertificate(
                                "service-one".equals(host) ? "service-two" : "service-one");
                        List<X509Certificate> snapshot = new java.util.ArrayList<>();
                        certificatesCollector.values().forEach(snapshot::addAll);
                        assertThat(snapshot).doesNotContain(certificateOfTheOtherService);
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                }));
            }

            start.countDown();

            for (Future<?> future : futures) {
                future.get(30, TimeUnit.SECONDS);
            }
        } finally {
            executorService.shutdownNow();
        }

        assertThat(failure.get()).isNull();
        assertThat(client.getCertificatesCollector()).isEmpty();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, List<X509Certificate>> getCertificatesCollector(Object context) throws Exception {
        Class<?> contextClass = Class.forName("nl.altindag.ssl.util.CertificateExtractingClient$CertificateCapturingContext");
        java.lang.reflect.Field certificatesCollectorField = contextClass.getDeclaredField("certificatesCollector");
        certificatesCollectorField.setAccessible(true);
        return (Map<String, List<X509Certificate>>) certificatesCollectorField.get(context);
    }

}
