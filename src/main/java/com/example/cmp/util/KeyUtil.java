package com.example.cmp.util;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.*;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.RSAPublicKeySpec;

/** Utility for loading/saving key pairs in PEM format. */
public final class KeyUtil {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private KeyUtil() {}

    /**
     * Load a key pair from a PEM file containing either a key pair or a private key.
     * If only private key available and it's RSA CRT key, reconstruct public key.
     */
    public static KeyPair loadKeyPair(File pemFile) throws Exception {
        try (Reader r = new FileReader(pemFile); PEMParser parser = new PEMParser(r)) {
            Object obj = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");
            if (obj instanceof PEMKeyPair) {
                return converter.getKeyPair((PEMKeyPair) obj);
            }
            if (obj instanceof org.bouncycastle.asn1.pkcs.PrivateKeyInfo) {
                PrivateKey privateKey = converter.getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) obj);
                if (privateKey instanceof RSAPrivateCrtKey) {
                    RSAPrivateCrtKey rsa = (RSAPrivateCrtKey) privateKey;
                    RSAPublicKeySpec pubSpec = new RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent());
                    PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(pubSpec);
                    return new KeyPair(publicKey, privateKey);
                }
                throw new IllegalArgumentException("Unable to reconstruct public key from private key type: " + privateKey.getAlgorithm());
            }
            throw new IllegalArgumentException("Unsupported PEM object: " + obj);
        }
    }

    /** Save a key pair (private key only) to PEM file if file not exists. */
    public static void savePrivateKeyIfAbsent(KeyPair kp, File pemFile) throws Exception {
        if (pemFile.exists()) return;
        try (Writer w = new FileWriter(pemFile); JcaPEMWriter pemWriter = new JcaPEMWriter(w)) {
            pemWriter.writeObject(kp.getPrivate());
        }
    }
}