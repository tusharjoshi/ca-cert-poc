package com.example.cmp.util;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.*;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

/**
 * Utility class for CMP operations
 */
public class CMPUtils {
    
    /**
     * Convert X.509 certificate to PEM format
     * 
     * @param cert Certificate to convert
     * @return PEM formatted string
     * @throws Exception if conversion fails
     */
    public static String certificateToPEM(X509Certificate cert) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(sw)) {
            pemWriter.writeObject(cert);
        }
        return sw.toString();
    }
    
    /**
     * Convert private key to PEM format
     * 
     * @param key Private key to convert
     * @return PEM formatted string
     * @throws Exception if conversion fails
     */
    public static String privateKeyToPEM(PrivateKey key) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(sw)) {
            pemWriter.writeObject(key);
        }
        return sw.toString();
    }
    
    /**
     * Save certificate in PEM format
     * 
     * @param cert Certificate to save
     * @param filePath Output file path
     * @throws Exception if save fails
     */
    public static void saveCertificatePEM(X509Certificate cert, String filePath) throws Exception {
        try (FileWriter fw = new FileWriter(filePath);
             JcaPEMWriter pemWriter = new JcaPEMWriter(fw)) {
            pemWriter.writeObject(cert);
        }
    }
    
    /**
     * Save private key in PEM format
     * 
     * @param key Private key to save
     * @param filePath Output file path
     * @throws Exception if save fails
     */
    public static void savePrivateKeyPEM(PrivateKey key, String filePath) throws Exception {
        try (FileWriter fw = new FileWriter(filePath);
             JcaPEMWriter pemWriter = new JcaPEMWriter(fw)) {
            pemWriter.writeObject(key);
        }
    }
    
    /**
     * Extract Common Name from X500Name
     * 
     * @param name X500Name to extract from
     * @return Common Name or empty string if not found
     */
    public static String extractCN(X500Name name) {
        if (name == null) {
            return "";
        }
        return name.getRDNs(BCStyle.CN)[0].getFirst().getValue().toString();
    }
    
    /**
     * Format byte array as hex string
     * 
     * @param bytes Byte array to format
     * @return Hex string
     */
    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
    
    /**
     * Convert hex string to byte array
     * 
     * @param hex Hex string
     * @return Byte array
     */
    public static byte[] hexToBytes(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Invalid hex string");
        }
        byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return bytes;
    }
    
    /**
     * Print certificate information
     * 
     * @param cert Certificate to print
     */
    public static void printCertificateInfo(X509Certificate cert) {
        System.out.println("Certificate Information:");
        System.out.println("  Subject: " + cert.getSubjectX500Principal());
        System.out.println("  Issuer: " + cert.getIssuerX500Principal());
        System.out.println("  Serial Number: " + cert.getSerialNumber());
        System.out.println("  Valid From: " + cert.getNotBefore());
        System.out.println("  Valid To: " + cert.getNotAfter());
        System.out.println("  Signature Algorithm: " + cert.getSigAlgName());
        System.out.println("  Public Key Algorithm: " + cert.getPublicKey().getAlgorithm());
    }
    
    /**
     * Validate X.500 Distinguished Name format
     * 
     * @param dn Distinguished Name string
     * @return true if valid, false otherwise
     */
    public static boolean isValidDN(String dn) {
        try {
            new X500Name(dn);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
