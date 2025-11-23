package com.example.cmp;

import com.example.cmp.util.CMPUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.security.cert.X509Certificate;

/**
 * Main class demonstrating CMP client usage
 */
public class CMPClientMain {
    private static final Logger logger = LoggerFactory.getLogger(CMPClientMain.class);
    
    public static void main(String[] args) {
        try {
            logger.info("Starting CMP Client");
            
            // Load configuration
            CMPConfig config = new CMPConfig();
            
            // Check if config file is provided
            if (args.length > 0 && new File(args[0]).exists()) {
                logger.info("Loading configuration from: {}", args[0]);
                config.loadFromFile(args[0]);
            } else {
                logger.info("Using default configuration");
                config.setDefaults();
            }
            
            logger.info("Configuration: {}", config);
            
            // Validate configuration
            if (!CMPUtils.isValidDN(config.getSubjectDN())) {
                logger.error("Invalid subject DN: {}", config.getSubjectDN());
                System.exit(1);
            }
            
            if (!CMPUtils.isValidDN(config.getIssuerDN())) {
                logger.error("Invalid issuer DN: {}", config.getIssuerDN());
                System.exit(1);
            }
            
            // Create CMP client
            CMPClient client = new CMPClient(
                config.getCaUrl(),
                config.getSubjectDN(),
                config.getIssuerDN()
            );
            
            // Set authentication if provided
            if (config.getSenderKID() != null && !config.getSenderKID().isEmpty()) {
                logger.info("Setting authentication credentials");
                client.setAuthentication(
                    config.getSenderKID().getBytes(),
                    config.getSharedSecret().toCharArray()
                );
            }
            
            // Generate key pair
            logger.info("Generating {} key pair with size {}", 
                config.getKeyAlgorithm(), config.getKeySize());
            client.generateKeyPair(config.getKeyAlgorithm(), config.getKeySize());
            
            // Request certificate (using initialization request)
            logger.info("Requesting certificate from CA...");
            X509Certificate certificate = client.requestCertificateInitialization();
            
            // Print certificate information
            System.out.println("\n" + "=".repeat(70));
            System.out.println("Certificate obtained successfully!");
            System.out.println("=".repeat(70));
            CMPUtils.printCertificateInfo(certificate);
            System.out.println("=".repeat(70) + "\n");
            
            // Save certificate in DER format
            String certPath = config.getCertOutputPath();
            client.saveCertificate(certificate, certPath);
            logger.info("Certificate saved to: {}", certPath);
            
            // Save certificate in PEM format
            String certPemPath = certPath.replace(".der", ".pem");
            CMPUtils.saveCertificatePEM(certificate, certPemPath);
            logger.info("Certificate (PEM) saved to: {}", certPemPath);
            
            // Save private key in DER format
            String keyPath = config.getKeyOutputPath();
            client.savePrivateKey(keyPath);
            logger.info("Private key saved to: {}", keyPath);
            
            // Save private key in PEM format
            String keyPemPath = keyPath.replace(".der", ".pem");
            CMPUtils.savePrivateKeyPEM(client.getKeyPair().getPrivate(), keyPemPath);
            logger.info("Private key (PEM) saved to: {}", keyPemPath);
            
            System.out.println("\nOutput files:");
            System.out.println("  Certificate (DER): " + certPath);
            System.out.println("  Certificate (PEM): " + certPemPath);
            System.out.println("  Private Key (DER): " + keyPath);
            System.out.println("  Private Key (PEM): " + keyPemPath);
            
            logger.info("CMP Client completed successfully");
            
        } catch (Exception e) {
            logger.error("Error during CMP operation", e);
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}
