package it.hackerinside.etk.core.PKCS11;

import java.io.IOException;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.cms.ecc.ECCCMSSharedInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.jcajce.JceKeyAgreeAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultSecretKeySizeProvider;
import org.bouncycastle.util.Pack;

/**
 * ECDH CMS recipients for non-exportable PKCS#11 keys (stdDH + X9.63 KDF, RFC 5753).
 * HSM: raw ECDH. Software: KDF, AES key unwrap, content decryption.
 */
public final class Pkcs11KeyAgreement {
    private static final Provider BC = new BouncyCastleProvider();

    private Pkcs11KeyAgreement() {}
    
    /**
     * CMS enveloped-data recipient using PKCS#11-backed ECDH.
     */
    public static final class Enveloped extends JceKeyAgreeEnvelopedRecipient {
        private final PrivateKey key;
        private final Provider hsm;
        
        /**
         * Creates a recipient using the private key and recipient certificate.
         *
         * @param key the PKCS#11 private key
         * @param cert the recipient certificate
         * @param hsm the PKCS#11 provider
         */
        public Enveloped(PrivateKey key, X509Certificate cert, Provider hsm) {
            this(key, algorithmOf(cert), hsm);
        }
        
        /**
         * Creates a recipient using an explicit private key algorithm identifier.
         *
         * @param key the PKCS#11 private key
         * @param algorithmIdentifier the private key algorithm identifier
         * @param hsm the PKCS#11 provider
         */
        public Enveloped(PrivateKey key, AlgorithmIdentifier algorithmIdentifier, Provider hsm) {
			   super(key);
			   this.key = key;
			   this.hsm = hsm;
			
			   setPrivateKeyAlgorithmIdentifier(algorithmIdentifier); // Stops BC calling key.getEncoded()
			   setContentProvider(BC);
		}

        @Override
        protected Key extractSecretKey(AlgorithmIdentifier keyEncAlg, AlgorithmIdentifier contentAlg,
                SubjectPublicKeyInfo sender, ASN1OctetString ukm, byte[] wrappedKey) throws CMSException {
            return unwrap(key, hsm, keyEncAlg, contentAlg, sender, ukm, wrappedKey);
        }
    }
    
    /**
     * CMS authenticated enveloped-data recipient using PKCS#11-backed ECDH.
     */
    public static final class AuthEnveloped extends JceKeyAgreeAuthEnvelopedRecipient {
        private final PrivateKey key;
        private final Provider hsm;
        
        /**
         * Creates a recipient using the private key and recipient certificate.
         *
         * @param key the PKCS#11 private key
         * @param cert the recipient certificate
         * @param hsm the PKCS#11 provider
         */
        public AuthEnveloped(PrivateKey key, X509Certificate cert, Provider hsm) {
            this(key, algorithmOf(cert), hsm);
        }
        /**
         * Creates a recipient using an explicit private key algorithm identifier.
         *
         * @param key the PKCS#11 private key
         * @param algorithmIdentifier the private key algorithm identifier
         * @param hsm the PKCS#11 provider
         */
        public AuthEnveloped(PrivateKey key, AlgorithmIdentifier algorithmIdentifier, Provider hsm) {
			   super(key);
			   this.key = key;
			   this.hsm = hsm;
			
			   setPrivateKeyAlgorithmIdentifier(algorithmIdentifier); // Stops BC calling key.getEncoded()
			   setContentProvider(BC);
		}

        @Override
        protected Key extractSecretKey(AlgorithmIdentifier keyEncAlg, AlgorithmIdentifier contentAlg,
                SubjectPublicKeyInfo sender, ASN1OctetString ukm, byte[] wrappedKey) throws CMSException {
            return unwrap(key, hsm, keyEncAlg, contentAlg, sender, ukm, wrappedKey);
        }
    }
    
    /**
     * Extracts the public key algorithm identifier from a certificate.
     *
     * @param cert the X.509 certificate
     * @return the public key algorithm identifier
     */
    private static AlgorithmIdentifier algorithmOf(X509Certificate cert) {
        return SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded()).getAlgorithm();
    }
    
    /**
     * Maps a key agreement KDF algorithm OID to its digest name.
     *
     * @param oid the key agreement algorithm OID
     * @return the corresponding digest algorithm name
     * @throws CMSException if the algorithm is unsupported
     */
    private static String kdfHash(ASN1ObjectIdentifier oid) throws CMSException {
        return switch (oid.getId()) {
            case "1.3.133.16.840.63.0.2" -> "SHA-1";
            case "1.3.132.1.11.0" -> "SHA-224";
            case "1.3.132.1.11.1" -> "SHA-256";
            case "1.3.132.1.11.2" -> "SHA-384";
            case "1.3.132.1.11.3" -> "SHA-512";
            default -> throw new CMSException("Unsupported key agreement algorithm: " + oid);
        };
    }
    
    /**
     * Derives the key-encryption key using ECDH and X9.63-KDF, then unwraps
     * the content-encryption key.
     *
     * @param key the PKCS#11 private key
     * @param hsm the PKCS#11 provider
     * @param keyEncAlg the key agreement algorithm identifier
     * @param contentAlg the content encryption algorithm identifier
     * @param sender the sender's ephemeral public key
     * @param ukm the user keying material
     * @param wrappedKey the wrapped content-encryption key
     * @return the unwrapped content-encryption key
     * @throws CMSException if key agreement, derivation or unwrapping fails
     */
    private static Key unwrap(PrivateKey key, Provider hsm, AlgorithmIdentifier keyEncAlg,
            AlgorithmIdentifier contentAlg, SubjectPublicKeyInfo sender, ASN1OctetString ukm,
            byte[] wrappedKey) throws CMSException {
        byte[] z = null;
        byte[] kek = null;
        try {
            MessageDigest md = MessageDigest.getInstance(kdfHash(keyEncAlg.getAlgorithm()));
            AlgorithmIdentifier wrapAlg = AlgorithmIdentifier.getInstance(keyEncAlg.getParameters());

            PublicKey senderKey = KeyFactory.getInstance("EC", BC)
                    .generatePublic(new X509EncodedKeySpec(sender.getEncoded()));

            // 1) Raw ECDH inside the HSM
            KeyAgreement ka = KeyAgreement.getInstance("ECDH", hsm);
            ka.init(key);
            ka.doPhase(senderKey, true);
            z = ka.generateSecret();

            // 2) X9.63 KDF over ECC-CMS-SharedInfo
            int kekBits = new DefaultSecretKeySizeProvider().getKeySize(wrapAlg);
            byte[] sharedInfo = new ECCCMSSharedInfo(wrapAlg,
                    ukm == null ? null : ukm.getOctets(),
                    Pack.intToBigEndian(kekBits)).getEncoded(ASN1Encoding.DER);
            kek = x963Kdf(md, z, sharedInfo, kekBits / 8);

            // 3) Unwrap the content encryption key
            Cipher cipher = Cipher.getInstance(wrapAlg.getAlgorithm().getId(), BC);
            cipher.init(Cipher.UNWRAP_MODE, new SecretKeySpec(kek, "AES"));
            String cekAlg = contentAlg.getAlgorithm().getId().startsWith("2.16.840.1.101.3.4.1.")
                    ? "AES" : contentAlg.getAlgorithm().getId();
            return cipher.unwrap(wrappedKey, cekAlg, Cipher.SECRET_KEY);
        } catch (GeneralSecurityException | IOException | ProviderException e) {
            throw new CMSException("PKCS#11 ECDH key unwrap failed: " + e.getMessage(), e);
        } finally {
            if (z != null) Arrays.fill(z, (byte) 0);
            if (kek != null) Arrays.fill(kek, (byte) 0);
        }
    }
    
    /**
     * Derives keying material using the ANSI X9.63 KDF.
     *
     * <p>Computes successive digest blocks using
     * {@code Hash(Z || Counter || SharedInfo)}, where the counter is a
     * 32-bit big-endian integer starting at 1. The resulting blocks are
     * concatenated and truncated to the requested length.
     *
     * @param md the message digest algorithm
     * @param z the shared secret
     * @param sharedInfo optional shared information
     * @param length the requested output length in bytes
     * @return the derived keying material
     */
    private static byte[] x963Kdf(MessageDigest md, byte[] z, byte[] sharedInfo, int length) {
        byte[] out = new byte[length];
        for (int counter = 1, off = 0; off < length; counter++) {
            md.update(z);
            md.update(Pack.intToBigEndian(counter));
            byte[] block = md.digest(sharedInfo);
            int n = Math.min(block.length, length - off);
            System.arraycopy(block, 0, out, off, n);
            off += n;
            Arrays.fill(block, (byte) 0);
        }
        return out;
    }
}