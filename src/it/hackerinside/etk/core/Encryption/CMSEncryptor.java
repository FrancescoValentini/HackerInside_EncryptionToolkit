package it.hackerinside.etk.core.Encryption;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;

import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedDataStreamGenerator;
import org.bouncycastle.cms.CMSEnvelopedDataStreamGenerator;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.PasswordRecipient.PRF;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter;

import it.hackerinside.etk.core.Models.AsymmetricAlgorithm;
import it.hackerinside.etk.core.Models.EncodingOption;
import it.hackerinside.etk.core.Models.PQCAlgorithms;
import it.hackerinside.etk.core.Models.SymmetricAlgorithms;
import it.hackerinside.etk.core.PEM.PemOutputStream;

/**
 * A CMS (Cryptographic Message Syntax) encryptor for encrypting data using
 * various symmetric algorithms and encoding options. Supports both RSA key
 * transport and ECC key agreement schemes.
 * 
 * @author Francesco Valentini
 */
public class CMSEncryptor implements Encryptor {
    private SymmetricAlgorithms encryptionAlgorithm;
    private EncodingOption encoding;
    private int bufferSize;
    private ArrayList<X509Certificate> recipients;
    private HashMap<byte[], SecretKey> symRecipients;
    private ArrayList<char[]> passwordRecipients;
    private boolean useOnlySKI = false;
    private volatile boolean aborted = false;
    private boolean useOAEP = true;
    /**
     * Constructs a new CMSEncryptor with the specified parameters.
     *
     * @param encryptionAlgorithm the symmetric encryption algorithm to use
     * @param encoding the encoding option for the output (DER or PEM)
     * @param bufferSize the buffer size
     */
    public CMSEncryptor(SymmetricAlgorithms encryptionAlgorithm, EncodingOption encoding, int bufferSize) {
        this.encryptionAlgorithm = encryptionAlgorithm;
        this.encoding = encoding;
        this.bufferSize = bufferSize;
        this.recipients = new ArrayList<>();
        this.symRecipients = new HashMap<>();
        this.passwordRecipients = new ArrayList<>();
    }
    
    /**
     * Adds one or more recipient certificates to the list of recipients for the encryption process.
     * This method allows for adding multiple recipients at once using varargs.
     *
     * @param recipient one or more X.509 certificates representing the recipients
     *                  to be included in the encryption process.
     *                  The certificates will be used to encrypt the data for each recipient.
     */
    public void addRecipients(X509Certificate... recipient) {recipients.addAll(Arrays.asList(recipient));}
    public void addRecipients(byte[] kid, SecretKey recipient) {symRecipients.put(kid, recipient);}
    public void addRecipients(char[] password) {passwordRecipients.add(password);}
    
    /**
     * If TRUE, forces the RecipientInfoGenerator to include ONLY the recipient's SKI.
     * @param value
     */
    public void setUseOnlySKI(boolean value) {
    	this.useOnlySKI = value;
    }
    
    /**
     * Aborts the encryption
     */
    public void abort() {
    	this.aborted = true;
    }
    
    /**
     * Enables or disables the use of OAEP padding.
     *
     * @param value {@code true} to use OAEP, {@code false} otherwise
     */
    public void setUseOAEP(boolean value) {
    	this.useOAEP = value;
    }
    
    /**
     * Encrypts data from an InputStream to an OutputStream using CMS encryption.
     * The method automatically handles the appropriate recipient info generation
     * based on the recipient certificate's public key algorithm.
     *
     * @param input the input stream containing the data to encrypt
     * @param output the output stream where the encrypted data will be written
     * @throws Exception if encryption fails due to cryptographic errors, I/O errors,
     *                   or unsupported algorithms
     */
    public void encrypt(InputStream input, OutputStream output) throws Exception {
    	JceCMSContentEncryptorBuilder builder = 
    			new JceCMSContentEncryptorBuilder(encryptionAlgorithm.getCipherASN1())
                .setSecureRandom(new SecureRandom());
    	
    	if(encryptionAlgorithm.getProvider() != null) 
    		builder.setProvider(encryptionAlgorithm.getProvider());
    		
        OutputEncryptor encryptor = builder.build();

        try (OutputStream encodedOut = wrapEncoding(output)) {
            OutputStream cmsOut;

            if (encryptionAlgorithm.isAEAD()) {
                CMSAuthEnvelopedDataStreamGenerator generator = getAuthGenerator();
                generator.setBufferSize(bufferSize);
                cmsOut = generator.open(encodedOut, (OutputAEADEncryptor)encryptor);
            } else {
                CMSEnvelopedDataStreamGenerator generator = getGenerator();
                generator.setBufferSize(bufferSize);
                cmsOut = generator.open(encodedOut, encryptor);
            }
            try (cmsOut) {
                byte[] buffer = new byte[bufferSize];
                int bytesRead;
                
                while ((bytesRead = input.read(buffer))!= -1) {
                    if (aborted || Thread.currentThread().isInterrupted()) {
                        throw new InterruptedIOException("Encryption aborted");
                    }
                    
                    cmsOut.write(buffer, 0, bytesRead);
                }
            }
        }
    }
    
    /**
     * Encrypts a file using CMS encryption and writes the result to another file.
     *
     * @param inputFile the file containing the data to encrypt
     * @param outputFile the file where the encrypted data will be written
     * @throws Exception if encryption fails due to cryptographic errors, I/O errors,
     *                   or unsupported algorithms
     */
    public void encrypt(File inputFile, File outputFile) throws Exception {
        try (InputStream in = new FileInputStream(inputFile);
                OutputStream out = new FileOutputStream(outputFile)) {
               encrypt(in, out);
           }
    }
    
    /**
     * Wraps the output stream with the appropriate encoding based on the encoding option.
     * If PEM encoding is selected, returns a PemOutputStream; otherwise returns the
     * original output stream for DER encoding.
     *
     * @param output the original output stream
     * @return an output stream wrapped with the appropriate encoding
     */
    private OutputStream wrapEncoding(OutputStream output) {
        if (encoding == EncodingOption.ENCODING_PEM) {
            // Returns a PemOutputStream parameterized for "CMS"
            return new PemOutputStream(output, "CMS");
        } else {
            // DER: direct writing
            return output;
        }
    }
    
    /**
     * Creates a {@link CMSEnvelopedDataStreamGenerator} for generating the CMS (Cryptographic Message Syntax)
     * enveloped data stream. This method configures the generator with the recipient information
     * (including the recipient's certificate) to ensure the data is encrypted for the correct recipients.
     * It iterates over the list of recipients and adds the appropriate recipient information for each.
     *
     * @return a configured {@link CMSEnvelopedDataStreamGenerator} that will be used
     *         to encrypt data for the recipients.
     * @throws Exception if an error occurs while generating recipient information
     *                   or if the recipient's certificate cannot be processed.
     *                   This could happen if the recipient's public key algorithm is unsupported.
     */
    private CMSEnvelopedDataStreamGenerator getGenerator() throws Exception {
        CMSEnvelopedDataStreamGenerator generator = new CMSEnvelopedDataStreamGenerator();
        // Add recipients
        for (X509Certificate recipient : new ArrayList<>(recipients)) {
            generator.addRecipientInfoGenerator(createRecipientInfoGenerator(recipient));
        }
        
        // Symmetric recipients (KEK)
        for (var entry : new HashMap<>(symRecipients).entrySet()) {
            byte[] keyIdentifier = entry.getKey();
            SecretKey key = entry.getValue();

            generator.addRecipientInfoGenerator(
                buildSymmetricRecipientInfo(keyIdentifier, key)
            );
        }
        
        // Password Recipients
        for(char[] pwd : passwordRecipients) {
        	generator.addRecipientInfoGenerator(buildPasswordRecipientInfo(pwd));
        }
        return generator;
    }
    
    /**
     * Builds a CMS {@link RecipientInfoGenerator} for password-based encryption using PBKDF2.
     * 
     * 
	 * @param password the password used to derive the encryption key
	 * @return a configured {@link RecipientInfoGenerator} ready for CMS encryption
	 * @throws CMSException if the generator cannot be initialized
     */
    private RecipientInfoGenerator buildPasswordRecipientInfo(char[] password) throws CMSException {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        JcePasswordRecipientInfoGenerator generator = new JcePasswordRecipientInfoGenerator(
        		CMSAlgorithm.AES256_CBC,
                        password
                );
        generator.setProvider("BC");
        generator.setSecureRandom(random);

        // PKCS#5 UTF-8 conversion
        generator.setPasswordConversionScheme(PasswordRecipient.PKCS5_SCHEME2_UTF8);

        // PBKDF2 parameters
        generator.setSaltAndIterationCount(salt,600_000);
        
        // PRF
        generator.setPRF(PRF.HMacSHA256);
        
        return generator;
    }
    
    /**
     * Creates a {@link CMSAuthEnvelopedDataStreamGenerator} for generating authenticated
     * CMS (Cryptographic Message Syntax) enveloped data streams. This method configures
     * the generator with all recipient information required for authenticated encryption,
     * including both X.509 certificate recipients and symmetric KEK (Key Encryption Key)
     * recipients.
     *
     * <p>The method iterates through the configured recipient collections and adds the
     * appropriate recipient information generators to the CMS generator instance.
     *
     * @return a configured {@link CMSAuthEnvelopedDataStreamGenerator} that will be used
     *         to generate authenticated encrypted data streams for the configured recipients.
     * @throws Exception if an error occurs while generating recipient information,
     *                   processing certificates, or creating KEK recipient generators.
     *                   This may occur if a recipient's algorithm is unsupported or
     *                   if the recipient configuration is invalid.
     */
    private CMSAuthEnvelopedDataStreamGenerator getAuthGenerator() throws Exception {

        CMSAuthEnvelopedDataStreamGenerator generator =
                new CMSAuthEnvelopedDataStreamGenerator();

        // X509 recipients
        for (X509Certificate recipient : new ArrayList<>(recipients)) {
            generator.addRecipientInfoGenerator(
                    createRecipientInfoGenerator(recipient)
            );
        }

        // KEK recipients
        for (var entry : new HashMap<>(symRecipients).entrySet()) {

            byte[] keyIdentifier = entry.getKey();
            SecretKey key = entry.getValue();

            generator.addRecipientInfoGenerator(
                    buildSymmetricRecipientInfo(keyIdentifier, key)
            );
        }

        // Password Recipients
        for(char[] pwd : passwordRecipients) {
        	generator.addRecipientInfoGenerator(buildPasswordRecipientInfo(pwd));
        }
        return generator;
    }

    /**
     * Creates an appropriate RecipientInfoGenerator based on the recipient certificate's
     * public key algorithm. Supports RSA key transport, ECC key agreement schemes and PQC
     *
     * @param recipientCert the recipient's X.509 certificate
     * @return a RecipientInfoGenerator configured for the recipient's public key algorithm
     * @throws Exception if the public key algorithm is not supported or if key generation fails
     */
    private RecipientInfoGenerator createRecipientInfoGenerator(X509Certificate recipientCert) throws Exception {
        if (isSupportedPQC(recipientCert)) return buildPQCRecipientInfo(recipientCert);
        
        AsymmetricAlgorithm alg = AsymmetricAlgorithm.fromCertificate(recipientCert);
    	return switch (alg) {
    	    case RSA -> buildRSARecipientInfo(recipientCert);
    	    case EC  -> buildECRecipientInfo(recipientCert);
    	    default  -> throw new IllegalArgumentException(
                    "Unsupported public key algorithm: " + alg
    	            ); 
    	};
    }

    private boolean isSupportedPQC(X509Certificate cert) {
        PQCAlgorithms alg = PQCAlgorithms.fromCertificate(cert);
        if (alg == null) return false;
        if (alg.canSign) {
            throw new IllegalArgumentException(
                "Only KEM algorithms are supported for encryption: " + alg
            );
        }

        return true;
    }

    /**
     * Creates an ML-KEM RecipientInfoGenerator
     * @param recipientCert the recipient's X.509 certificate
     * @return a RecipientInfoGenerator configured for the recipient's public key 
     */    
    private RecipientInfoGenerator buildPQCRecipientInfo(X509Certificate recipientCert) throws Exception {
        ASN1ObjectIdentifier keyWrapAlg = encryptionAlgorithm.suggestedKeyWrap();

        PublicKey pub = recipientCert.getPublicKey();
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(pub.getEncoded());
        ASN1ObjectIdentifier keyOid = spki.getAlgorithm().getAlgorithm();
 
        if (PQCAlgorithms.getPureKems().contains(keyOid)) {
            // Re-parse with the exact parameter set, not the generic "ML-KEM"
            KeyFactory kf = KeyFactory.getInstance(keyOid.getId(), "BC");
            pub = kf.generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
        }
        // composite OIDs: use the key as-is

        return new JceKEMRecipientInfoGenerator(getSKI(recipientCert), pub, keyWrapAlg)
                .setProvider("BC");
    }
    
    /**
     * Creates an ECC RecipientInfoGenerator
     * @param recipientCert the recipient's X.509 certificate
     * @return a RecipientInfoGenerator configured for the recipient's public key 
     * @throws Exception 
     */
    private RecipientInfoGenerator buildECRecipientInfo(X509Certificate recipientCert) throws Exception {
        // Elliptic Curve Diffie-Hellman (ECDH)
        KeyPair eph = getEphemeralECCKeys(recipientCert);
        
        JceKeyAgreeRecipientInfoGenerator recipientInfoGenerator = new JceKeyAgreeRecipientInfoGenerator(
                CMSAlgorithm.ECDH_SHA256KDF,
                eph.getPrivate(),
                eph.getPublic(),
                encryptionAlgorithm.suggestedKeyWrap()
        );
        if(this.useOnlySKI) { // SKI only
        	recipientInfoGenerator.addRecipient(getSKI(recipientCert),recipientCert.getPublicKey());
        }else { // Issuer + Recipient SN
        	recipientInfoGenerator.addRecipient(recipientCert);
        }
        return recipientInfoGenerator;
    }

    
    /**
     * Creates an RSA RecipientInfoGenerator
     * @param recipientCert the recipient's X.509 certificate
     * @return a RecipientInfoGenerator configured for the recipient's public key 
     */
    private RecipientInfoGenerator buildRSARecipientInfo(X509Certificate recipientCert) throws InvalidAlgorithmParameterException, NoSuchAlgorithmException, CertificateEncodingException {
    	if(useOAEP) {
        	JcaAlgorithmParametersConverter paramsConverter = new JcaAlgorithmParametersConverter();
        	OAEPParameterSpec oaepParams = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        	AlgorithmIdentifier algorithmIdentifier = paramsConverter.getAlgorithmIdentifier(PKCSObjectIdentifiers.id_RSAES_OAEP, oaepParams);
        	
        	if(this.useOnlySKI) { // SKI only
        		return new JceKeyTransRecipientInfoGenerator(
        				getSKI(recipientCert),
        				algorithmIdentifier,
        				recipientCert.getPublicKey()
        		);
        	}
        	
        	// Issuer + Recipient SN
            return new JceKeyTransRecipientInfoGenerator(recipientCert,algorithmIdentifier);
    	}else {
        	if(this.useOnlySKI) { // SKI only
        		return new JceKeyTransRecipientInfoGenerator(
        				getSKI(recipientCert),
        				recipientCert.getPublicKey()
        		);
        	}
        	
        	// Issuer + Recipient SN
            return new JceKeyTransRecipientInfoGenerator(recipientCert);
    	}
    }
    
    private RecipientInfoGenerator buildSymmetricRecipientInfo(byte[] kid, SecretKey key) throws Exception {
        return new JceKEKRecipientInfoGenerator(
        		sha256(kid), // Hash the key identifier to avoid exposing the raw identifier
                key
        );
    }
    
	private byte[] sha256(byte[] input) {
	    try {
	        MessageDigest digest = MessageDigest.getInstance("SHA-256");
	        return digest.digest(input);
	    } catch (NoSuchAlgorithmException e) {
	        throw new RuntimeException("SHA-256 not available", e);
	    }
	}

    /**
     * Return a RFC 3280 type 1 key identifier
     * @param recipientCert
     * @return Return a RFC 3280 type 1 key identifier
     * @throws NoSuchAlgorithmException
     */
    private byte[] getSKI(X509Certificate recipientCert) throws NoSuchAlgorithmException {
    	return new JcaX509ExtensionUtils()
    			.createSubjectKeyIdentifier(recipientCert.getPublicKey())
    			.getKeyIdentifier();
    }

    /**
     * Generates ephemeral ECC key pairs for ECDH key agreement.
     * The key parameters are derived from the recipient's public key to ensure compatibility.
     *
     * @return a KeyPair containing ephemeral ECC keys
     * @throws NoSuchAlgorithmException if the ECC algorithm is not available
     * @throws NoSuchProviderException if the BC provider is not available
     * @throws InvalidAlgorithmParameterException if the key parameters are invalid
     */
    private KeyPair getEphemeralECCKeys(X509Certificate recipient) throws Exception {
        PublicKey publicKey = recipient.getPublicKey();

        if (!(publicKey instanceof ECPublicKey ecPublicKey)) {
            throw new IllegalArgumentException("Recipient key is not EC");
        }

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC");
        SecureRandom random = new SecureRandom();

        ECGenParameterSpec curveSpec = resolveCurveSpec(publicKey, ecPublicKey);

        if (curveSpec != null) {
            keyPairGenerator.initialize(curveSpec, random);
        } else {
            keyPairGenerator.initialize(ecPublicKey.getParams(), random);
        }

        return keyPairGenerator.generateKeyPair();
    }

    /**
     * Resolves the elliptic curve specification ({@link ECGenParameterSpec}) from a given
     * {@link PublicKey} instance.
     *
     *
     * <p>If the key uses explicit curve parameters instead of a named curve, this method
     * returns {@code null}.</p>
     *
     * @param publicKey   the public key to analyze (must be EC-based)
     * @param ecPublicKey the EC public key instance (currently unused but may be helpful
     *                    for future extensions or validation)
     * @return an {@code ECGenParameterSpec} representing the named curve, or {@code null}
     *         if the key uses explicit parameters
     * @throws Exception if the key encoding cannot be parsed or processed
     */
    private ECGenParameterSpec resolveCurveSpec(PublicKey publicKey, ECPublicKey ecPublicKey) throws Exception {
        SubjectPublicKeyInfo spki =
                SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());

        ASN1Encodable params = spki.getAlgorithm().getParameters();

        if (!(params instanceof ASN1ObjectIdentifier oid)) {
            return null; // explicit parameters case
        }

        String curveName = ECNamedCurveTable.getName(oid);

        // Prefer named curve, fallback to OID string
        return (curveName != null)
                ? new ECGenParameterSpec(curveName)
                : new ECGenParameterSpec(oid.getId());
    }
}