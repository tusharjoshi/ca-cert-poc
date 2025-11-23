package com.example.cmp.ejbca;

import com.example.cmp.CMPClient;
import com.example.cmp.util.CMPUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.X509Certificate;

/**
 * Example demonstrating how to use {@link CMPClient} with an EJBCA CMP endpoint.
 *
 * EJBCA default CMP servlet endpoints (depending on version/config):
 *   - http://<host>:8080/ejbca/publicweb/cmp
 *   - https://<host>:8443/ejbca/publicweb/cmp
 *
 * Protection options supported by EJBCA include:
 *   - Shared secret (End Entity password) MAC-based protection
 *   - Signature-based protection (using an existing enrollment key/cert)
 *
 * This example uses signature-based protection via the generated key pair.
 * For initial enrollment with shared secret, supply senderKID (end entity username)
 * and sharedSecret (end entity password) through CMPClient#setAuthentication and
 * adapt CMPClient to use PKMACBuilder for MAC protection if required by your CA policy.
 */
public class EjbcaCmpClientExample {
    private static final Logger logger = LoggerFactory.getLogger(EjbcaCmpClientExample.class);

    public static void main(String[] args) {
        // Adjust host/port to your EJBCA deployment
        String ejbcaCmpUrl = "http://localhost:8080/ejbca/publicweb/cmp";
        // Subject DN you want for the issued certificate (must match EJBCA end entity profile constraints)
        String subjectDN = "CN=ejbca-test-client,O=Example Org,C=US";
        // Issuer DN (optional - can be left blank if CA fills it). Provide if known.
        String issuerDN = "CN=ManagementCA,O=Example Org,C=US"; // Replace with actual CA DN from EJBCA

        try {
            logger.info("Starting EJBCA CMP enrollment example");
            CMPClient client = new CMPClient(ejbcaCmpUrl, subjectDN, issuerDN);

            // Optional: set shared secret authentication (End Entity username + password)
            // Uncomment and configure if using MAC-based protection
            // client.setAuthentication("endEntityUsername".getBytes(), "endEntityPassword".toCharArray());

            // Generate key pair for enrollment
            client.generateKeyPair("RSA", 2048);

            // Perform initialization request (ir) to obtain a certificate
            X509Certificate cert = client.requestCertificateInitialization();

            // Display certificate info
            CMPUtils.printCertificateInfo(cert);

            // Save artifacts
            client.saveCertificate(cert, "ejbca-certificate.der");
            CMPUtils.saveCertificatePEM(cert, "ejbca-certificate.pem");
            client.savePrivateKey("ejbca-private-key.der");
            CMPUtils.savePrivateKeyPEM(client.getKeyPair().getPrivate(), "ejbca-private-key.pem");

            logger.info("EJBCA CMP enrollment completed. Files written: ejbca-certificate.(der|pem), ejbca-private-key.(der|pem)");
        } catch (Exception e) {
            logger.error("EJBCA CMP enrollment failed", e);
            System.err.println("Enrollment error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}
