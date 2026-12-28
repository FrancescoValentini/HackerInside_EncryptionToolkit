package it.hackerinside.etk.core.Encryption;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.security.Key;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.cert.X509Certificate;
import java.util.Collection;

import javax.crypto.SecretKey;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1SequenceParser;
import org.bouncycastle.asn1.ASN1StreamParser;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataParser;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataParser;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.KEKRecipientInformation;
import org.bouncycastle.cms.PasswordRecipientInformation;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceKEKAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;

import it.hackerinside.etk.core.Models.AsymmetricAlgorithm;
import it.hackerinside.etk.core.Models.EncodingOption;
import it.hackerinside.etk.core.Models.PQCAlgorithms;
import it.hackerinside.etk.core.PEM.PemInputStream;
import it.hackerinside.etk.core.PKCS11.HsmKek;
import it.hackerinside.etk.core.PKCS11.Pkcs11KeyAgreement;

/**
 * A CMS (Cryptographic Message Syntax) decryptor for decrypting data using
 * various symmetric algorithms and encoding options. Supports both RSA key
 * transport and ECC key agreement schemes.
 * 
 * @author Francesco Valentini
 */
public class CMSDecryptor {
	private PrivateKey privateKey;
	private X509Certificate certificate;
	private EncodingOption encoding;
	private int bufferSize;
	private volatile boolean aborted = false;
	private Provider provider;
	private SecretKey secretKey;
	private char[] password;
	
    private boolean useAuth = false;
	
	/**
	 * Constructs a new CMSDecryptor with the specified parameters.
	 * 
	 * @param privateKey
	 * @param encoding the encoding option for the output (DER or PEM)
	 * @param bufferSize the buffer size
	 */
	public CMSDecryptor(PrivateKey privateKey, X509Certificate certificate, EncodingOption encoding, int bufferSize) {
		this.privateKey = privateKey;
		this.encoding = encoding;
		this.bufferSize = bufferSize;
		this.certificate = certificate;
	}
	
	/**
	 * Constructs a new CMSDecryptor with the specified parameters.
	 * 
	 * @param secretKey
	 * @param encoding the encoding option for the output (DER or PEM)
	 * @param bufferSize the buffer size
	 */
	public CMSDecryptor(SecretKey secretKey, EncodingOption encoding, int bufferSize) {
		this.secretKey = secretKey;
		this.encoding = encoding;
		this.bufferSize = bufferSize;
	}
	
	public CMSDecryptor(char[] password, EncodingOption encoding, int bufferSize) {
		this.password = password;
		this.encoding = encoding;
		this.bufferSize = bufferSize;
	} 
	/**
	 * Aborts the decryption
	 */
    public void abort() {
    	this.aborted = true;
    }
    
    /**
     * Set the cryptographic provider
     * @param p
     */
    public void setProvider(Provider p) {
    	this.provider = p;
    }
	
    /**
     * Decrypts data from an InputStream to an OutputStream using CMS decryption.
     * The method automatically handles the appropriate recipient selection
     *
     * @param input the input stream containing the data to decrypt
     * @param output the output stream where the decrypted data will be written
     * @throws Exception if decryption fails due to cryptographic errors, I/O errors,
     *                   or unsupported algorithms
     */
    public void decrypt(InputStream input, OutputStream output) throws Exception  {
    	InputStream cmsInput = wrapDecoding(input);
    	Collection<RecipientInformation> recipients = findRecipients(cmsInput);
    	decryptInternal(output, recipients, false);
    }
    
    private void decryptInternal(OutputStream output, Collection<RecipientInformation> recipients, boolean forceBCUsage) throws Exception {
        Exception failure = new Exception("Unable to decrypt CMS data with the provided private key");
        byte[] buffer = new byte[bufferSize];

        for (RecipientInformation recipient : recipients) {
            try (InputStream decryptedStream = (isPKCS11Key(privateKey) || isPKCS11Key(secretKey))
                    ? createRecipientContentStreamPKCS11(recipient)
                    : createRecipientContentStream(recipient, forceBCUsage)) {

                int bytesRead;
                while ((bytesRead = decryptedStream.read(buffer)) != -1) {
                    if (aborted || Thread.currentThread().isInterrupted()) {
                        throw new InterruptedIOException("Decryption aborted");
                    }
                    output.write(buffer, 0, bytesRead);
                }
                output.flush();
                return; // success

            } catch (InterruptedIOException e) {
                throw e; // an abort shouldn't try the next recipient
            } catch (Exception e) {
                failure.addSuppressed(e);
            }
        }
        throw failure;
    }
    
    /**
     * Decrypts a file using CMS decryption and writes the result to another file.
     *
     * @param inputFile the file containing the data to decrypt
     * @param outputFile the file where the decrypted data will be written
     * @throws Exception if decryption fails due to cryptographic errors, I/O errors,
     *                   or unsupported algorithms
     */
    public void decrypt(File inputFile, File outputFile) throws Exception {

        ASN1ObjectIdentifier type = detectContentType(inputFile);
        long inputSize = inputFile.length();
        
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(outputFile), bufferSize)) {

            if (CMSObjectIdentifiers.envelopedData.equals(type)) {
            	useAuth = false;
                try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile),bufferSize)) {
                    CMSEnvelopedDataParser parser = new CMSEnvelopedDataParser(wrapDecoding(in));
                    try {
                        decryptInternal(out, parser.getRecipientInfos().getRecipients(),false);
                    } finally {
                        parser.close();
                    }
                }
            } else if (CMSObjectIdentifiers.authEnvelopedData.equals(type)) {
            	useAuth = true;
                try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile),bufferSize)) {
                    CMSAuthEnvelopedDataParser parser = new CMSAuthEnvelopedDataParser(wrapDecoding(in));
                    try {
                    	boolean forceBC = inputSize > 2147483647 ? true : false;
                        decryptInternal(out, parser.getRecipientInfos().getRecipients(), forceBC);
                    } finally {
                        parser.close();
                    }
                }
            } else {
                throw new CMSException("Unsupported CMS content type: " + type);
            }
        }
    }
    

    private ASN1ObjectIdentifier detectContentType(File file) throws IOException {
        try (InputStream in = new BufferedInputStream(new FileInputStream(file),bufferSize)) {

            ASN1StreamParser parser = new ASN1StreamParser(wrapDecoding(in));

            ASN1SequenceParser sequence = (ASN1SequenceParser) parser.readObject();

            return (ASN1ObjectIdentifier) sequence.readObject();
        }
    }
    /**
     * Parses and extracts recipient information from CMS (Cryptographic Message Syntax) enveloped data.
     *
     * @param cmsInput the input stream containing CMS enveloped data
     * @return a collection of {@link RecipientInformation} objects representing the recipients
     *         in the CMS data structure
     * @throws CMSException if the CMS data is malformed, cannot be parsed, or if no recipient
     *         information is found in the data
     * @throws IOException if an I/O error occurs while reading from the input stream
     * @throws NullPointerException if the cmsInput parameter is null
     *
     */
    private Collection<RecipientInformation> findRecipients(InputStream cmsInput)
            throws CMSException, IOException {

        try (ASN1InputStream asn1 = new ASN1InputStream(cmsInput)) {
            ContentInfo contentInfo = ContentInfo.getInstance(asn1.readObject());
            ASN1ObjectIdentifier contentType = contentInfo.getContentType();

            if (CMSObjectIdentifiers.authEnvelopedData.equals(contentType)) {
            	useAuth = true;
                return new CMSAuthEnvelopedData(contentInfo).getRecipientInfos().getRecipients();
            } else if (CMSObjectIdentifiers.envelopedData.equals(contentType)) {
            	useAuth = false;
                return new CMSEnvelopedData(contentInfo).getRecipientInfos().getRecipients();
            } else {
                throw new CMSException("Unsupported CMS content type: " + contentType.getId());
            }
        }
    }
    
    /**
     * Creates an input stream for reading the decrypted content of a CMS recipient.
     * The method automatically selects the appropriate decryption mechanism based on
     * the asymmetric algorithm of the provided private key.
     *
     * @param recipient the recipient information containing the encrypted content
     * @return an InputStream providing access to the decrypted content
     * @throws CMSException if the asymmetric algorithm is not supported or if
     *         decryption fails. Supported algorithms are RSA and EC (Elliptic Curve)
     * @throws IOException if an I/O error occurs during stream creation or decryption
     * @throws NullPointerException if the recipient or private key is null
     *
     */
	private InputStream createRecipientContentStream(RecipientInformation recipient, boolean forceBCUsage) throws CMSException, IOException {
		if(!this.useAuth) return createNormalRecipientContentStream(recipient);
		else return createAuthRecipientContentStream(recipient,  forceBCUsage);
    }
	
	private InputStream createNormalRecipientContentStream(RecipientInformation recipient) throws CMSException, IOException {
	    if (recipient instanceof KEKRecipientInformation kekRecipient) {
	        return kekRecipient.getContentStream(new JceKEKEnvelopedRecipient(this.secretKey)).getContentStream();
	    }
		
	    if (recipient instanceof PasswordRecipientInformation) {
	    	JcePasswordEnvelopedRecipient decryptor = new JcePasswordEnvelopedRecipient(password);
	        return recipient.getContentStream(decryptor).getContentStream();
	    }
	    
		ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(recipient.getKeyEncryptionAlgOID());
		
		if(PQCAlgorithms.fromOID(oid) != null && !PQCAlgorithms.fromOID(oid).canSign) { // PQC
			return recipient
                    .getContentStream(new JceKEMEnvelopedRecipient(privateKey))
                    .getContentStream();
		}
		
        AsymmetricAlgorithm keyAlgo = algFromCMSOid(oid);
        
        return switch (keyAlgo) {
            case RSA -> recipient
                        .getContentStream(new JceKeyTransEnvelopedRecipient(privateKey))
                        .getContentStream();
            case EC -> recipient
                        .getContentStream(new JceKeyAgreeEnvelopedRecipient(privateKey).setUnwrappingProvider("BC"))
                        .getContentStream();
            default -> throw new CMSException("Unsupported asymmetric algorithm: " + keyAlgo);
        };
    }
	
	private InputStream createAuthRecipientContentStream(
	        RecipientInformation recipient,
	        boolean forceBCUsage) throws CMSException, IOException {

	    if (recipient instanceof KEKRecipientInformation kekRecipient) { // KEKRecipientInformation
	        JceKEKAuthEnvelopedRecipient decryptor =
	                new JceKEKAuthEnvelopedRecipient(this.secretKey);

	        if (forceBCUsage) {
	            decryptor.setProvider("BC");
	        }

	        return kekRecipient.getContentStream(decryptor).getContentStream();
	    }

	    if (recipient instanceof PasswordRecipientInformation) { // PasswordRecipientInformation
	        JcePasswordAuthEnvelopedRecipient decryptor =
	                new JcePasswordAuthEnvelopedRecipient(password);

	        if (forceBCUsage) {
	            decryptor.setProvider("BC");
	        }

	        return recipient.getContentStream(decryptor).getContentStream();
	    }
	    
	    // Asymmetric recipients

	    ASN1ObjectIdentifier oid =
	            new ASN1ObjectIdentifier(recipient.getKeyEncryptionAlgOID());

	    if (PQCAlgorithms.fromOID(oid) != null
	            && !PQCAlgorithms.fromOID(oid).canSign) { // KEMAuthEnvelopedRecipient

	        JceKEMAuthEnvelopedRecipient decryptor =
	                new JceKEMAuthEnvelopedRecipient(privateKey);

	        if (forceBCUsage) {
	            decryptor.setProvider("BC");
	        }

	        return recipient.getContentStream(decryptor).getContentStream();
	    }

	    AsymmetricAlgorithm keyAlgo = algFromCMSOid(oid);

	    return switch (keyAlgo) {
	        case RSA -> {
	            JceKeyTransAuthEnvelopedRecipient decryptor =
	                    new JceKeyTransAuthEnvelopedRecipient(privateKey);

	            if (forceBCUsage) {
	                decryptor.setProvider("BC");
	            }

	            yield recipient.getContentStream(decryptor).getContentStream();
	        }

	        case EC -> {
	            JceKeyAgreeAuthEnvelopedRecipient decryptor =
	                    new JceKeyAgreeAuthEnvelopedRecipient(privateKey);

	            if (forceBCUsage) {
	                decryptor.setProvider("BC");
	            }

	            yield recipient.getContentStream(decryptor).getContentStream();
	        }

	        default -> throw new CMSException(
	                "Unsupported asymmetric algorithm: " + keyAlgo);
	    };
	}
	
	private AsymmetricAlgorithm algFromCMSOid(ASN1ObjectIdentifier oid) {
		String id = oid.getId();
	    if (PKCSObjectIdentifiers.rsaEncryption.getId().equals(id) || PKCSObjectIdentifiers.id_RSAES_OAEP.getId().equals(id)) {
	            return AsymmetricAlgorithm.RSA;
	        }

	    // EC (ECDH CMS)
	    // 1.3.133.16.840.63.0.2 = LEGACY dhSinglePass-stdDH-sha1kdf-scheme
	    if (id.startsWith("1.3.132.1.11") || id.equals("1.3.133.16.840.63.0.2")) {
	        return AsymmetricAlgorithm.EC;
	    }
	    return null;
	}
	
	private InputStream createRecipientContentStreamPKCS11(RecipientInformation recipient) throws CMSException, IOException {
		if(!this.useAuth) return createNormalRecipientContentStreamPKCS11(recipient);
		else return createAuthRecipientContentStreamPKCS11(recipient);
    }
	
	private InputStream createNormalRecipientContentStreamPKCS11(RecipientInformation recipient) throws CMSException, IOException {
	    if (recipient instanceof KEKRecipientInformation kekRecipient) { // KEKRecipientInformation
	        JceKEKEnvelopedRecipient decryptor = HsmKek.recipient(secretKey, provider);
	        return kekRecipient.getContentStream(decryptor).getContentStream();
	    }
		ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(recipient.getKeyEncryptionAlgOID());
		if(PQCAlgorithms.fromOID(oid) != null && !PQCAlgorithms.fromOID(oid).canSign) { // PQC
			return recipient
                    .getContentStream(
                    		new JceKEMEnvelopedRecipient(privateKey)
                    		.setProvider(provider)
                    		.setContentProvider("BC")
                    		.setMustProduceEncodableUnwrappedKey(false)
                    		)
                    .getContentStream();
		}
		
        AsymmetricAlgorithm keyAlgo = algFromCMSOid(oid); 
        return switch (keyAlgo) {
            case RSA -> recipient
                        .getContentStream(
                        		new JceKeyTransEnvelopedRecipient(privateKey)
                        		.setProvider(provider)
                        		.setContentProvider("BC")
                        		.setMustProduceEncodableUnwrappedKey(false)
                        		)
                        .getContentStream();
            case EC -> recipient
			            .getContentStream(
			            		new Pkcs11KeyAgreement.Enveloped(privateKey, this.certificate, this.provider))
			            .getContentStream();
            default -> throw new CMSException("Unsupported asymmetric algorithm: " + keyAlgo);
        };
    }
	
	private InputStream createAuthRecipientContentStreamPKCS11(RecipientInformation recipient) throws CMSException, IOException {
	    if (recipient instanceof KEKRecipientInformation kekRecipient) { // KEKRecipientInformation
	        JceKEKAuthEnvelopedRecipient decryptor = HsmKek.authRecipient(secretKey, provider);
	        return kekRecipient.getContentStream(decryptor).getContentStream();
	    }
	    
		ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(recipient.getKeyEncryptionAlgOID());
		if(PQCAlgorithms.fromOID(oid) != null && !PQCAlgorithms.fromOID(oid).canSign) { // PQC
			return recipient
                    .getContentStream(
                    		new JceKEMAuthEnvelopedRecipient(privateKey)
                    		.setProvider(provider)
                    		.setContentProvider("BC")
                    		.setMustProduceEncodableUnwrappedKey(false)
                    		)
                    .getContentStream();
		}
		
        AsymmetricAlgorithm keyAlgo = algFromCMSOid(oid); 
        return switch (keyAlgo) {
            case RSA -> recipient
                        .getContentStream(
                        		new JceKeyTransAuthEnvelopedRecipient(privateKey)
                        		.setProvider(provider)
                        		.setContentProvider("BC")
                        		.setMustProduceEncodableUnwrappedKey(false)
                        		)
                        .getContentStream();
            case EC -> recipient
            .getContentStream(
            		new Pkcs11KeyAgreement.AuthEnveloped(privateKey, this.certificate, this.provider))
            .getContentStream();
            default -> throw new CMSException("Unsupported asymmetric algorithm: " + keyAlgo);
        };
    }
	
    /**
     * Wraps the input stream with the appropriate decoding based on the encoding option.
     * If PEM encoding is selected, returns a PemInputStream; otherwise returns the
     * original input stream for DER encoding.
     *
     * @param input the original input stream
     * @return an input stream wrapped with the appropriate decoding
     * @throws IOException 
     */
    private InputStream wrapDecoding(InputStream input) throws IOException {
        if (encoding == EncodingOption.ENCODING_PEM) {
            return new PemInputStream(input);
        } else {
            return input;
        }
    }

    
    /**
     * Checks if the provided PrivateKey is a PKCS#11 key.
     *
     * @param key The PrivateKey to be checked.
     * @return true if the key is a PKCS#11 key, false otherwise.
     */
    private boolean isPKCS11Key(Key key) {
    	if(key == null) return false;
        return key.getClass().getName().startsWith("sun.security.pkcs11");
    }

}
