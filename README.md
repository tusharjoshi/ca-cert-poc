# CA Certificate CMP Client

A Java client implementation for obtaining certificates from a Certificate Authority (CA) using the Certificate Management Protocol (CMP) with BouncyCastle library version 1.82.

## Overview

This project provides implementation of a CMP client that can:

- Request certificates from a CA server using initialization requests (ir)
- Request certificates using certification requests (cr)
- Support MAC-based protection with shared secrets
- Generate RSA/EC key pairs
- Save certificates and private keys in DER and PEM formats

## Building the Project (Gradle)

The project has been converted to Gradle (Java 17). All former Maven build files have been removed.

```bash
# Compile and run tests
gradle build

# Produce fat (all dependencies) executable JAR
gradle fatJar

# Run main application
java -jar build/libs/ca-cert-poc-1.0-SNAPSHOT-all.jar cmp-config.properties
```

If you prefer the Gradle Wrapper, generate it locally (network restrictions prevent automatic generation here):

```bash
gradle wrapper --gradle-version 9.2
./gradlew build
```

## Configuration

Create a `cmp-config.properties` file with the following properties:

```properties
# CA Server URL
ca.url=http://localhost:8080/cmp

# Subject Distinguished Name for the certificate
subject.dn=CN=Test Client,O=Example Org,C=US

# Issuer Distinguished Name (CA name)
issuer.dn=CN=Example CA,O=Example Org,C=US

# Key generation settings
key.algorithm=RSA
key.size=2048

# Authentication credentials
auth.sender.kid=client-001
auth.shared.secret=shared-secret-123

# Output file paths
output.cert=certificate.der
output.key=private-key.der
```

## Usage

### Running with Configuration File

```bash
java -jar build/libs/ca-cert-poc-1.0-SNAPSHOT-all.jar cmp-config.properties
```

### Running with Default Configuration

```bash
java -jar build/libs/ca-cert-poc-1.0-SNAPSHOT-all.jar
```

### Programmatic Usage

```java
import com.example.cmp.CMPClient;
import java.security.cert.X509Certificate;

// Create CMP client
CMPClient client = new CMPClient(
    "http://ca.example.com:8080/cmp",
    "CN=My Client,O=My Org,C=US",
    "CN=My CA,O=My Org,C=US"
);

// Set authentication (optional)
client.setAuthentication(
    "client-001".getBytes(),
    "shared-secret".toCharArray()
);

// Generate key pair
client.generateKeyPair("RSA", 2048);

// Request certificate
X509Certificate cert = client.requestCertificateInitialization();

// Save certificate and key
client.saveCertificate(cert, "certificate.der");
client.savePrivateKey("private-key.der");
```

### EJBCA Example

To run the EJBCA CMP example (adjust host/port to your deployment):

```bash
java -cp target/ca-cert-poc-1.0-SNAPSHOT-shaded.jar com.example.cmp.ejbca.EjbcaCmpClientExample
```

If using MAC-based protection with End Entity username/password:

```java
client.setAuthentication("endEntityUsername".getBytes(), "endEntityPassword".toCharArray());
```

Ensure an End Entity is created in EJBCA with matching Subject DN and status NEW prior to enrollment.

### OpenSSL Command Parity Example

The following Java example (`OpenSslIrExample`) mirrors this OpenSSL CMP invocation:

```bash
openssl cmp -cmd ir \
    -server ca-server:8081/pkix/ \
    -ref 2733 -secret pass:somepassword \
    -recipient '/C=IN/O=Customer Inc./CN=CustomerIssuingCA' \
    -newkey key-x-x.pem -subject '/CN=device.customer.com' \
    -certout /tmp/cert-0-0.pem -extracertsout /tmp/cacert-0-0.pem
```

Running the command

```bash
java -cp build/libs/ca-cert-poc-1.0-SNAPSHOT-all.jar com.example.cmp.OpenSslIrExample
```

## CMP Protocol Overview

The Certificate Management Protocol (CMP) is defined in RFC 4210 and provides a standardized way to manage certificates. This implementation supports:

### Message Types

1. **Initialization Request (ir)**: Used for initial certificate enrollment
2. **Certification Request (cr)**: Used for subsequent certificate requests

### Message Flow

```text
Client                                CA Server
   |                                      |
   |  1. Generate Key Pair                |
   |                                      |
   |  2. Create CMP Request (ir/cr)       |
   |     - Certificate Template           |
   |     - Proof of Possession (POP)      |
   |     - MAC Protection                 |
   |                                      |
   |  3. HTTP POST Request                |
   |------------------------------------>|
   |                                      |
   |  4. Process Request                  |
   |     - Verify POP                     |
   |     - Validate Authentication        |
   |     - Issue Certificate              |
   |                                      |
   |  5. HTTP Response (ip/cp)            |
   |<------------------------------------|
   |                                      |
   |  6. Extract Certificate              |
   |                                      |
```

## Authentication

The client supports MAC-based authentication using:
- **Sender KID**: Key Identifier for the client
- **Shared Secret**: Pre-shared secret between client and CA

This provides message authentication and integrity protection.

## Output Files

The client generates the following files:

1. **certificate.der** - Certificate in DER (binary) format
2. **certificate.pem** - Certificate in PEM (text) format
3. **private-key.der** - Private key in DER format
4. **private-key.pem** - Private key in PEM format

## Viewing Certificate Information

```bash
# View PEM certificate
openssl x509 -in certificate.pem -text -noout

# Convert DER to PEM
openssl x509 -in certificate.der -inform DER -out certificate.pem -outform PEM

# View private key
openssl rsa -in private-key.pem -text -noout
```

## Testing with Mock CA

For testing without a real CA server, you can:

1. Set up a mock CMP server using tools like:
   - EJBCA (open-source PKI/CA)
   - OpenXPKI
   - Custom mock server

2. Or modify the code to work with your specific CA implementation

## Troubleshooting

### Connection Issues

If you encounter connection errors:
- Verify the CA URL is correct and accessible
- Check firewall settings
- Ensure the CA server is running and accepting CMP requests

### Authentication Failures

If authentication fails:
- Verify sender KID matches CA configuration
- Ensure shared secret is correct
- Check CA logs for specific error messages

### Certificate Request Rejected

If the certificate request is rejected:
- Verify subject DN format is correct
- Ensure key size meets CA requirements
- Check CA policy for allowed certificate profiles

## Security Considerations

1. **Shared Secret Protection**: Store shared secrets securely (use environment variables or secure vaults)
2. **Private Key Security**: Protect private key files with appropriate file permissions
3. **Transport Security**: Consider using HTTPS for production deployments
4. **Key Size**: Use at least 2048 bits for RSA keys
5. **Certificate Validation**: Validate received certificates against CA certificate

## Advanced Features

### Using EC Keys

```java
client.generateKeyPair("EC", 256);  // or 384, 521
```

### Using Certification Request Instead of Initialization

```java
X509Certificate cert = client.requestCertification();
```

## API Reference

### CMPClient

Main client class for CMP operations.

**Methods:**
- `CMPClient(String caUrl, String subject, String issuer)` - Constructor
- `setAuthentication(byte[] senderKID, char[] sharedSecret)` - Set auth credentials
- `generateKeyPair(String algorithm, int keySize)` - Generate key pair
- `requestCertificateInitialization()` - Request certificate via ir
- `requestCertification()` - Request certificate via cr
- `saveCertificate(X509Certificate cert, String filePath)` - Save certificate
- `savePrivateKey(String filePath)` - Save private key

### CMPConfig

Configuration management class.

**Methods:**
- `loadFromFile(String configFilePath)` - Load from properties file
- `setDefaults()` - Set default values

### CMPUtils

Utility methods for CMP operations.

**Methods:**
- `certificateToPEM(X509Certificate cert)` - Convert to PEM
- `privateKeyToPEM(PrivateKey key)` - Convert key to PEM
- `saveCertificatePEM(X509Certificate cert, String filePath)` - Save as PEM
- `savePrivateKeyPEM(PrivateKey key, String filePath)` - Save key as PEM
- `printCertificateInfo(X509Certificate cert)` - Print certificate details

## Contributing

Contributions are welcome! Please ensure:
- Code follows Java coding standards
- All tests pass
- Documentation is updated

## License

This project is provided as-is for educational and demonstration purposes.

## References

- [RFC 4210 - Certificate Management Protocol (CMP)](https://tools.ietf.org/html/rfc4210)
- [BouncyCastle Documentation](https://www.bouncycastle.org/documentation.html)
- [BouncyCastle Java Docs](https://javadoc.io/doc/org.bouncycastle/bcprov-jdk18on/latest/index.html)
