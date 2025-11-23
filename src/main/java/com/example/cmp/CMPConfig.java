package com.example.cmp;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Configuration class for CMP client
 * Loads settings from properties file or provides defaults
 */
public class CMPConfig {
    private String caUrl;
    private String subjectDN;
    private String issuerDN;
    private String keyAlgorithm;
    private int keySize;
    private String senderKID;
    private String sharedSecret;
    private String certOutputPath;
    private String keyOutputPath;
    
    /**
     * Load configuration from properties file
     * 
     * @param configFilePath Path to configuration file
     * @throws IOException if file cannot be read
     */
    public void loadFromFile(String configFilePath) throws IOException {
        Properties props = new Properties();
        try (InputStream input = new FileInputStream(configFilePath)) {
            props.load(input);
        }
        
        this.caUrl = props.getProperty("ca.url", "http://localhost:8080/cmp");
        this.subjectDN = props.getProperty("subject.dn", "CN=Test Client,O=Example Org,C=US");
        this.issuerDN = props.getProperty("issuer.dn", "CN=Example CA,O=Example Org,C=US");
        this.keyAlgorithm = props.getProperty("key.algorithm", "RSA");
        this.keySize = Integer.parseInt(props.getProperty("key.size", "2048"));
        this.senderKID = props.getProperty("auth.sender.kid", "");
        this.sharedSecret = props.getProperty("auth.shared.secret", "");
        this.certOutputPath = props.getProperty("output.cert", "certificate.der");
        this.keyOutputPath = props.getProperty("output.key", "private-key.der");
    }
    
    /**
     * Set default configuration values
     */
    public void setDefaults() {
        this.caUrl = "http://localhost:8080/cmp";
        this.subjectDN = "CN=Test Client,O=Example Org,C=US";
        this.issuerDN = "CN=Example CA,O=Example Org,C=US";
        this.keyAlgorithm = "RSA";
        this.keySize = 2048;
        this.senderKID = "client-001";
        this.sharedSecret = "shared-secret-123";
        this.certOutputPath = "certificate.der";
        this.keyOutputPath = "private-key.der";
    }
    
    // Getters and setters
    
    public String getCaUrl() {
        return caUrl;
    }
    
    public void setCaUrl(String caUrl) {
        this.caUrl = caUrl;
    }
    
    public String getSubjectDN() {
        return subjectDN;
    }
    
    public void setSubjectDN(String subjectDN) {
        this.subjectDN = subjectDN;
    }
    
    public String getIssuerDN() {
        return issuerDN;
    }
    
    public void setIssuerDN(String issuerDN) {
        this.issuerDN = issuerDN;
    }
    
    public String getKeyAlgorithm() {
        return keyAlgorithm;
    }
    
    public void setKeyAlgorithm(String keyAlgorithm) {
        this.keyAlgorithm = keyAlgorithm;
    }
    
    public int getKeySize() {
        return keySize;
    }
    
    public void setKeySize(int keySize) {
        this.keySize = keySize;
    }
    
    public String getSenderKID() {
        return senderKID;
    }
    
    public void setSenderKID(String senderKID) {
        this.senderKID = senderKID;
    }
    
    public String getSharedSecret() {
        return sharedSecret;
    }
    
    public void setSharedSecret(String sharedSecret) {
        this.sharedSecret = sharedSecret;
    }
    
    public String getCertOutputPath() {
        return certOutputPath;
    }
    
    public void setCertOutputPath(String certOutputPath) {
        this.certOutputPath = certOutputPath;
    }
    
    public String getKeyOutputPath() {
        return keyOutputPath;
    }
    
    public void setKeyOutputPath(String keyOutputPath) {
        this.keyOutputPath = keyOutputPath;
    }
    
    @Override
    public String toString() {
        return "CMPConfig{" +
                "caUrl='" + caUrl + '\'' +
                ", subjectDN='" + subjectDN + '\'' +
                ", issuerDN='" + issuerDN + '\'' +
                ", keyAlgorithm='" + keyAlgorithm + '\'' +
                ", keySize=" + keySize +
                ", senderKID='" + senderKID + '\'' +
                ", certOutputPath='" + certOutputPath + '\'' +
                ", keyOutputPath='" + keyOutputPath + '\'' +
                '}';
    }
}
