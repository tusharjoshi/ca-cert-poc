package com.example.cmp;

import com.example.cmp.util.CMPUtils;
import com.example.cmp.util.KeyUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

/**
 * Example replicating the behavior of the command:
 *
 * openssl cmp -cmd ir -server ca-server:8081/pkix/ \
 *   -ref 2733 -secret pass:somepassword \
 *   -recipient '/C=IN/O=Customer Inc./CN=CustomerIssuingCA' \
 *   -newkey key-x-x.pem -subject '/CN=device.customer.com' \
 *   -certout /tmp/cert-0-0.pem -extracertsout /tmp/cacert-0-0.pem
 */
public class OpenSslIrExample {
    private static final Logger logger = LoggerFactory.getLogger(OpenSslIrExample.class);

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public static void main(String[] args) {
        // Hard-coded values from the provided command; could be parameterized.
        String serverRaw = "ca-server:8081/pkix/";
        String serverUrl = normalizeServer(serverRaw); // ensure http:// prefix
        String ref = "2733"; // senderKID / reference
        String secret = "somepassword"; // shared secret (password based MAC)
        String recipientDnRaw = "/C=IN/O=Customer Inc./CN=CustomerIssuingCA";
        String subjectDnRaw = "/CN=device.customer.com";
        String keyPath = "key-x-x.pem";
        String certOut = "/tmp/cert-0-0.pem";
        String extraCertOut = "/tmp/cacert-0-0.pem";

        try {
            String recipientDN = convertOpensslStyleDN(recipientDnRaw);
            String subjectDN = convertOpensslStyleDN(subjectDnRaw);

            CMPClient client = new CMPClient(serverUrl, subjectDN, recipientDN);
            client.setAuthentication(ref.getBytes(), secret.toCharArray());

            File keyFile = new File(keyPath);
            KeyPair kp;
            if (keyFile.exists()) {
                logger.info("Loading existing key from {}", keyFile.getAbsolutePath());
                kp = KeyUtil.loadKeyPair(keyFile);
            } else {
                logger.info("Generating new RSA 2048 key pair (no existing key file)");
                client.generateKeyPair("RSA", 2048);
                kp = client.getKeyPair();
                KeyUtil.savePrivateKeyIfAbsent(kp, keyFile);
                logger.info("Saved new private key to {}", keyFile.getAbsolutePath());
            }
            client.setKeyPair(kp);

            logger.info("Sending initialization request (ir) to {}", serverUrl);
            X509Certificate cert = client.requestCertificateInitialization();

            // Save certificate (PEM) matching -certout
            CMPUtils.saveCertificatePEM(cert, certOut);
            logger.info("Saved certificate to {}", certOut);

            // Save extra certificates (chain) matching -extracertsout
            if (client.getLastResponseMessage() != null) {
                client.saveExtraCerts(client.getLastResponseMessage(), extraCertOut);
            }

            logger.info("OpenSSL IR example completed.");
            CMPUtils.printCertificateInfo(cert);
        } catch (Exception e) {
            logger.error("OpenSSL IR example failed", e);
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static String normalizeServer(String raw) {
        if (!raw.startsWith("http://") && !raw.startsWith("https://")) {
            return "http://" + raw;
        }
        return raw;
    }

    /** Convert openssl style '/C=IN/O=Org/CN=Name' to 'CN=Name,O=Org,C=IN' */
    private static String convertOpensslStyleDN(String opensslDn) {
        if (opensslDn == null || opensslDn.isEmpty()) return opensslDn;
        if (!opensslDn.startsWith("/")) return opensslDn; // already maybe RFC2253
        String[] parts = opensslDn.substring(1).split("/");
        // Maintain order reversing to typical RFC2253? We'll keep as given but join with commas.
        return String.join(",", parts);
    }
}