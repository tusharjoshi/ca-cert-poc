package com.example.cmp;

import org.bouncycastle.asn1.cmp.*;
import org.bouncycastle.asn1.crmf.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.cmp.*;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.PKMACValuesCalculator; // abstract
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.bouncycastle.operator.MacCalculator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.math.BigInteger;
import java.util.Date;

/**
 * CMP (Certificate Management Protocol) Client implementation
 * Supports certificate initialization and certification requests
 */
public class CMPClient {
    private static final Logger logger = LoggerFactory.getLogger(CMPClient.class);
    
    private final String caUrl;
    private final X500Name subject;
    private final X500Name issuer;
    private KeyPair keyPair;
    private byte[] senderKID;
    private char[] sharedSecret; // shared secret for PBM (Password Based MAC) protection
    private PKIMessage lastResponseMessage; // store last response for extraCerts access
    
    static {
        Security.addProvider(new BouncyCastleProvider());
    }
    
    /**
     * Constructor for CMP Client
     * 
     * @param caUrl URL of the CA server (e.g., http://ca.example.com:8080/cmp)
     * @param subject Subject DN for the certificate
     * @param issuer Issuer DN (CA name)
     */
    public CMPClient(String caUrl, String subject, String issuer) {
        this.caUrl = caUrl;
        this.subject = new X500Name(subject);
        this.issuer = new X500Name(issuer);
    }
    
    /**
     * Set authentication credentials for CMP
     * 
     * @param senderKID Sender Key Identifier
     * @param sharedSecret Shared secret for MAC-based protection
     */
    public void setAuthentication(byte[] senderKID, char[] sharedSecret) {
        this.senderKID = senderKID;
        this.sharedSecret = sharedSecret;
    }

    /**
     * Save extra certificates (chain) returned in CMP response.
     * @param responseMsg PKIMessage received from CA
     * @param filePath output file path (PEM)
     */
    public void saveExtraCerts(PKIMessage responseMsg, String filePath) throws Exception {
        CMPCertificate[] extra = responseMsg.getExtraCerts();
        if (extra == null || extra.length == 0) {
            logger.info("No extraCerts present in response.");
            return;
        }
        try (java.io.FileWriter fw = new java.io.FileWriter(filePath);
             org.bouncycastle.openssl.jcajce.JcaPEMWriter pemWriter = new org.bouncycastle.openssl.jcajce.JcaPEMWriter(fw)) {
            for (CMPCertificate cmpCertificate : extra) {
                byte[] certBytes = cmpCertificate.getEncoded();
                CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
                pemWriter.writeObject(cert);
            }
        }
        logger.info("Saved {} extra certificates to {}", extra.length, filePath);
    }
    
    /**
     * Generate a new key pair for certificate request
     * 
     * @param algorithm Key algorithm (e.g., "RSA", "EC")
     * @param keySize Key size in bits
     * @throws Exception if key generation fails
     */
    public void generateKeyPair(String algorithm, int keySize) throws Exception {
        logger.info("Generating {} key pair with size {}", algorithm, keySize);
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance(algorithm, "BC");
        keyGen.initialize(keySize, new SecureRandom());
        this.keyPair = keyGen.generateKeyPair();
        logger.info("Key pair generated successfully");
    }
    
    /**
     * Request a certificate from the CA using initialization request (ir)
     * 
     * @return The issued certificate
     * @throws Exception if certificate request fails
     */
    public X509Certificate requestCertificateInitialization() throws Exception {
        logger.info("Starting certificate initialization request");
        
        if (keyPair == null) {
            throw new IllegalStateException("Key pair not generated. Call generateKeyPair() first.");
        }
        
        // Create certificate request message value
        CertTemplateBuilder certTemplateBuilder = new CertTemplateBuilder();
        certTemplateBuilder.setSubject(subject);
        certTemplateBuilder.setIssuer(issuer);
        certTemplateBuilder.setPublicKey(SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));
        
        // Add validity period
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + (365L * 24 * 60 * 60 * 1000)); // 1 year
        OptionalValidity validity = new OptionalValidity(
            new Time(notBefore),
            new Time(notAfter)
        );
        certTemplateBuilder.setValidity(validity);
        
        CertTemplate certTemplate = certTemplateBuilder.build();
        
        // Create signer for POP
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
            .setProvider("BC")
            .build(keyPair.getPrivate());

        // Create certificate request message (crmf)
        CertificateRequestMessageBuilder certReqMsgBuilder =
            new CertificateRequestMessageBuilder(new BigInteger("1"));
        certReqMsgBuilder.setPublicKey(SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));
        certReqMsgBuilder.setSubject(subject);
        // Provide POP via signer
        certReqMsgBuilder.setProofOfPossessionSigningKeySigner(signer);
        
        CertificateRequestMessage certReqMsg = certReqMsgBuilder.build();
        
        // Create PKI message
        ProtectedPKIMessageBuilder msgBuilder = new ProtectedPKIMessageBuilder(
            PKIHeader.CMP_2000,
            new GeneralName(subject),
            new GeneralName(issuer)
        );
        
        msgBuilder.setMessageTime(new Date());
        msgBuilder.setTransactionID(generateTransactionId());
        msgBuilder.setSenderNonce(generateNonce());
        
        // Add certificate request
        msgBuilder.setBody(new PKIBody(PKIBody.TYPE_INIT_REQ, 
            new CertReqMessages(certReqMsg.toASN1Structure())));
        
        if (senderKID != null && senderKID.length > 0) {
            msgBuilder.setSenderKID(senderKID);
        }
        ProtectedPKIMessage message;
        if (sharedSecret != null && sharedSecret.length > 0) {
            PKMACBuilder macBuilder = new PKMACBuilder(new JcePKMACValuesCalculator());
            MacCalculator macCalculator = macBuilder.build(sharedSecret);
            message = msgBuilder.build(macCalculator);
        } else {
            ContentSigner tempSigner = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(keyPair.getPrivate());
            message = msgBuilder.build(tempSigner);
        }
        
        // Send request to CA
        logger.info("Sending initialization request to CA: {}", caUrl);
        byte[] response = sendCMPRequest(message.toASN1Structure().getEncoded());
        
        // Parse response
        PKIMessage responseMsg = PKIMessage.getInstance(response);
        this.lastResponseMessage = responseMsg;
        logger.info("Received response with body type: {}", responseMsg.getBody().getType());
        
        // Extract certificate from response
        return extractCertificateFromResponse(responseMsg);
    }
    
    /**
     * Request a certificate using certification request (cr)
     * Similar to initialization request but for subsequent certificates
     * 
     * @return The issued certificate
     * @throws Exception if certificate request fails
     */
    public X509Certificate requestCertification() throws Exception {
        logger.info("Starting certification request");
        
        if (keyPair == null) {
            throw new IllegalStateException("Key pair not generated. Call generateKeyPair() first.");
        }
        
        // Certification request (subsequent) - simpler template
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
            .setProvider("BC")
            .build(keyPair.getPrivate());

        CertificateRequestMessageBuilder certReqMsgBuilder =
            new CertificateRequestMessageBuilder(new BigInteger("2"));
        certReqMsgBuilder.setPublicKey(SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));
        certReqMsgBuilder.setSubject(subject);
        certReqMsgBuilder.setProofOfPossessionSigningKeySigner(signer);
        
        CertificateRequestMessage certReqMsg = certReqMsgBuilder.build();
        
        ProtectedPKIMessageBuilder msgBuilder = new ProtectedPKIMessageBuilder(
            PKIHeader.CMP_2000,
            new GeneralName(subject),
            new GeneralName(issuer)
        );
        
        msgBuilder.setMessageTime(new Date());
        msgBuilder.setTransactionID(generateTransactionId());
        msgBuilder.setSenderNonce(generateNonce());
        
        // Use TYPE_CERT_REQ for certification request
        msgBuilder.setBody(new PKIBody(PKIBody.TYPE_CERT_REQ, 
            new CertReqMessages(certReqMsg.toASN1Structure())));
        
        if (senderKID != null && senderKID.length > 0) {
            msgBuilder.setSenderKID(senderKID);
        }
        ProtectedPKIMessage message;
        if (sharedSecret != null && sharedSecret.length > 0) {
            PKMACBuilder macBuilder = new PKMACBuilder(new JcePKMACValuesCalculator());
            MacCalculator macCalculator = macBuilder.build(sharedSecret);
            message = msgBuilder.build(macCalculator);
        } else {
            ContentSigner tempSigner = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(keyPair.getPrivate());
            message = msgBuilder.build(tempSigner);
        }
        
        logger.info("Sending certification request to CA: {}", caUrl);
        byte[] response = sendCMPRequest(message.toASN1Structure().getEncoded());
        
        PKIMessage responseMsg = PKIMessage.getInstance(response);
        this.lastResponseMessage = responseMsg;
        logger.info("Received response with body type: {}", responseMsg.getBody().getType());
        
        return extractCertificateFromResponse(responseMsg);
    }
    
    /**
     * Send CMP request to CA server via HTTP
     * 
     * @param request Encoded CMP request
     * @return Encoded CMP response
     * @throws IOException if communication fails
     */
    private byte[] sendCMPRequest(byte[] request) throws IOException {
        URL url = new URL(caUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        
        try {
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/pkixcmp");
            connection.setDoOutput(true);
            connection.setDoInput(true);
            
            // Send request
            try (OutputStream os = connection.getOutputStream()) {
                os.write(request);
                os.flush();
            }
            
            // Read response
            int responseCode = connection.getResponseCode();
            logger.info("CA server response code: {}", responseCode);
            
            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException("CA server returned error code: " + responseCode);
            }
            
            try (InputStream is = connection.getInputStream();
                 ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096];
                int bytesRead;
                while ((bytesRead = is.read(buffer)) != -1) {
                    baos.write(buffer, 0, bytesRead);
                }
                return baos.toByteArray();
            }
        } finally {
            connection.disconnect();
        }
    }
    
    /**
     * Extract certificate from CMP response message
     * 
     * @param responseMsg CMP response message
     * @return Extracted X.509 certificate
     * @throws Exception if extraction fails
     */
    private X509Certificate extractCertificateFromResponse(PKIMessage responseMsg) throws Exception {
        PKIBody body = responseMsg.getBody();
        
        // Check response type
        int bodyType = body.getType();
        if (bodyType != PKIBody.TYPE_INIT_REP && bodyType != PKIBody.TYPE_CERT_REP) {
            // Check for error response
            if (bodyType == PKIBody.TYPE_ERROR) {
                ErrorMsgContent error = ErrorMsgContent.getInstance(body.getContent());
                PKIStatusInfo statusInfo = error.getPKIStatusInfo();
                throw new Exception("CA returned error: " + statusInfo.getStatusString());
            }
            throw new Exception("Unexpected response type: " + bodyType);
        }
        
        CertRepMessage certRepMsg = CertRepMessage.getInstance(body.getContent());
        CertResponse[] responses = certRepMsg.getResponse();
        
        if (responses == null || responses.length == 0) {
            throw new Exception("No certificate in response");
        }
        
        CertResponse certResponse = responses[0];
        PKIStatusInfo statusInfo = certResponse.getStatus();
        
        // Check status
        int status = statusInfo.getStatus().intValue();
        if (status != PKIStatus.GRANTED && status != PKIStatus.GRANTED_WITH_MODS) {
            throw new Exception("Certificate request failed with status: " + status);
        }
        
        // Extract certificate
        CertifiedKeyPair certKeyPair = certResponse.getCertifiedKeyPair();
        if (certKeyPair == null) {
            throw new Exception("No certified key pair in response");
        }
        
        CMPCertificate cmpCert = certKeyPair.getCertOrEncCert().getCertificate();
        byte[] certBytes = cmpCert.getEncoded();
        
        CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
            new ByteArrayInputStream(certBytes)
        );
        
        logger.info("Certificate received successfully");
        logger.info("Subject: {}", cert.getSubjectX500Principal());
        logger.info("Issuer: {}", cert.getIssuerX500Principal());
        logger.info("Valid from: {} to {}", cert.getNotBefore(), cert.getNotAfter());
        
        return cert;
    }
    
    /**
     * Generate a random transaction ID
     */
    private byte[] generateTransactionId() {
        byte[] transactionId = new byte[16];
        new SecureRandom().nextBytes(transactionId);
        return transactionId;
    }
    
    /**
     * Generate a random nonce
     */
    private byte[] generateNonce() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }
    
    /**
     * Get the generated key pair
     */
    public KeyPair getKeyPair() {
        return keyPair;
    }

    /**
     * Provide externally loaded key pair (e.g., from PEM file).
     * @param keyPair existing key pair
     */
    public void setKeyPair(KeyPair keyPair) {
        this.keyPair = keyPair;
    }
    /**
     * Get last CMP response (may be null if no request performed yet)
     */
    public PKIMessage getLastResponseMessage() {
        return lastResponseMessage;
    }
    
    /**
     * Save certificate to file
     * 
     * @param cert Certificate to save
     * @param filePath Output file path
     * @throws Exception if save fails
     */
    public void saveCertificate(X509Certificate cert, String filePath) throws Exception {
        try (FileOutputStream fos = new FileOutputStream(filePath)) {
            fos.write(cert.getEncoded());
        }
        logger.info("Certificate saved to: {}", filePath);
    }
    
    /**
     * Save private key to file
     * 
     * @param filePath Output file path
     * @throws Exception if save fails
     */
    public void savePrivateKey(String filePath) throws Exception {
        if (keyPair == null) {
            throw new IllegalStateException("No key pair available");
        }
        try (FileOutputStream fos = new FileOutputStream(filePath)) {
            fos.write(keyPair.getPrivate().getEncoded());
        }
        logger.info("Private key saved to: {}", filePath);
    }
}
