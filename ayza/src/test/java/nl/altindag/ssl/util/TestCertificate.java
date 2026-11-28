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

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.Principal;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

/**
 * Minimal in-memory certificate used by the concurrency tests so that no network
 * access and no mocking framework is required while simulating TLS handshakes.
 * Equality is based on the distinguished name so certificate chains can be
 * compared across requests.
 */
final class TestCertificate extends X509Certificate {

    private final String distinguishedName;

    TestCertificate(String distinguishedName) {
        this.distinguishedName = distinguishedName;
    }

    @Override
    public void checkValidity() {
        // no-op for testing
    }

    @Override
    public void checkValidity(Date date) {
        // no-op for testing
    }

    @Override
    public int getVersion() {
        return 3;
    }

    @Override
    public BigInteger getSerialNumber() {
        return BigInteger.ONE;
    }

    @Override
    public Principal getIssuerDN() {
        return () -> distinguishedName;
    }

    @Override
    public Principal getSubjectDN() {
        return () -> distinguishedName;
    }

    @Override
    public Date getNotBefore() {
        return new Date(0);
    }

    @Override
    public Date getNotAfter() {
        return new Date(Long.MAX_VALUE);
    }

    @Override
    public byte[] getTBSCertificate() {
        return new byte[0];
    }

    @Override
    public byte[] getSignature() {
        return new byte[0];
    }

    @Override
    public String getSigAlgName() {
        return "SHA256withRSA";
    }

    @Override
    public String getSigAlgOID() {
        return "1.2.840.113549.1.1.11";
    }

    @Override
    public byte[] getSigAlgParams() {
        return new byte[0];
    }

    @Override
    public boolean[] getIssuerUniqueID() {
        return new boolean[0];
    }

    @Override
    public boolean[] getSubjectUniqueID() {
        return new boolean[0];
    }

    @Override
    public boolean[] getKeyUsage() {
        return new boolean[0];
    }

    @Override
    public int getBasicConstraints() {
        return -1;
    }

    @Override
    public byte[] getEncoded() {
        return new byte[0];
    }

    @Override
    public void verify(java.security.PublicKey key) {
        // no-op for testing
    }

    @Override
    public void verify(java.security.PublicKey key, String sigProvider) {
        // no-op for testing
    }

    @Override
    public String toString() {
        return "TestCertificate[" + distinguishedName + "]";
    }

    @Override
    public java.security.PublicKey getPublicKey() {
        return null;
    }

    @Override
    public X500Principal getSubjectX500Principal() {
        return new X500Principal(distinguishedName);
    }

    @Override
    public X500Principal getIssuerX500Principal() {
        return new X500Principal(distinguishedName);
    }

    @Override
    public byte[] getExtensionValue(String oid) {
        return null;
    }

    @Override
    public Set<String> getCriticalExtensionOIDs() {
        return Collections.emptySet();
    }

    @Override
    public Set<String> getNonCriticalExtensionOIDs() {
        return Collections.emptySet();
    }

    @Override
    public boolean hasUnsupportedCriticalExtension() {
        return false;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof TestCertificate)) {
            return false;
        }
        return distinguishedName.equals(((TestCertificate) other).distinguishedName);
    }

    @Override
    public int hashCode() {
        return distinguishedName.hashCode();
    }
}
