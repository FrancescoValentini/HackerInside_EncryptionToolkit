package it.hackerinside.etk.core.PKCS11;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.Provider;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.KEKIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.KEKRecipientInfoGenerator;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEKAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKEnvelopedRecipient;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.GenericKey;
import org.bouncycastle.operator.OperatorException;
import org.bouncycastle.operator.SymmetricKeyWrapper;

/**
 * CMS KEK recipients for a non-extractable AES key.
 * RFC 3394 runs in Java every AES block operation with the KEK runs on the HSM (AES/ECB/NoPadding).
 */
public final class HsmKek {

    private HsmKek() {}

    public static RecipientInfoGenerator generator(byte[] keyId, SecretKey kek, Provider hsm) {
        int kekBits = sizeOf(kek); // read from the key, nothing to store
        SymmetricKeyWrapper wrapper = new SymmetricKeyWrapper(new AlgorithmIdentifier(oidFor(kekBits))) {
            @Override
            public byte[] generateWrappedKey(GenericKey contentKey) throws OperatorException {
                Object rep = contentKey.getRepresentation();
                byte[] cek = rep instanceof Key ? ((Key) rep).getEncoded() : (byte[]) rep;
                try {
                    return engine(true, kek, hsm).wrap(cek, 0, cek.length);
                } catch (Exception e) {
                    throw new OperatorException("cannot wrap key: " + e.getMessage(), e);
                }
            }
        };
        return new KEKRecipientInfoGenerator(new KEKIdentifier(keyId, null, null), wrapper) {};
    }

    /** For EnvelopedData */
    public static JceKEKEnvelopedRecipient recipient(SecretKey kek, Provider hsm) {
        JceKEKEnvelopedRecipient recipient = new JceKEKEnvelopedRecipient(kek) {
            @Override
            protected Key extractSecretKey(AlgorithmIdentifier keyAlg, AlgorithmIdentifier contentAlg,
                                           byte[] wrapped) throws CMSException {
                return unwrap(kek, hsm, keyAlg, wrapped);
            }
        };
        recipient.setContentProvider(new BouncyCastleProvider()); // content is processed in software
        return recipient;
    }

    /** For AuthEnvelopedData */
    public static JceKEKAuthEnvelopedRecipient authRecipient(SecretKey kek, Provider hsm) {
        JceKEKAuthEnvelopedRecipient recipient = new JceKEKAuthEnvelopedRecipient(kek) {
            @Override
            protected Key extractSecretKey(AlgorithmIdentifier keyAlg, AlgorithmIdentifier contentAlg,
                                           byte[] wrapped) throws CMSException {
                return unwrap(kek, hsm, keyAlg, wrapped);
            }
        };
        recipient.setContentProvider(new BouncyCastleProvider());
        return recipient;
    }

    private static Key unwrap(SecretKey kek, Provider hsm, AlgorithmIdentifier keyAlg, byte[] wrapped)
            throws CMSException {
        ASN1ObjectIdentifier oid = keyAlg.getAlgorithm();
        if (!oid.equals(oidFor(128)) && !oid.equals(oidFor(192)) && !oid.equals(oidFor(256))) {
            throw new CMSException("unsupported key wrap algorithm: " + oid);
        }
        try {
            byte[] cek = engine(false, kek, hsm).unwrap(wrapped, 0, wrapped.length);
            return new SecretKeySpec(cek, "AES");
        } catch (Exception e) {
            throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
        }
    }

    /** SunPKCS11 only reports the size of a non-extractable key in toString(). Fails if it is not there. */
    static int sizeOf(SecretKey kek) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d+) bits").matcher(kek.toString());
        if (!m.find()) {
            throw new IllegalStateException("cannot determine KEK size");
        }
        int n = Integer.parseInt(m.group(1));
        return n <= 32 ? n * 8 : n; // some loaded keys report bytes instead of bits
    }

    private static ASN1ObjectIdentifier oidFor(int bits) {
        switch (bits) {
            case 128: return NISTObjectIdentifiers.id_aes128_wrap;
            case 192: return NISTObjectIdentifiers.id_aes192_wrap;
            case 256: return NISTObjectIdentifiers.id_aes256_wrap;
            default: throw new IllegalArgumentException("bad AES key size: " + bits);
        }
    }

    private static RFC3394WrapEngine engine(boolean wrap, SecretKey kek, Provider hsm)
            throws GeneralSecurityException {
        Cipher ecb = Cipher.getInstance("AES/ECB/NoPadding", hsm);
        ecb.init(wrap ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, kek);

        RFC3394WrapEngine engine = new RFC3394WrapEngine(new BlockCipher() {
            public String getAlgorithmName() { return "AES"; }
            public int getBlockSize() { return 16; }
            public void init(boolean forEncryption, CipherParameters ignored) {} // already initialised
            public void reset() {}
            public int processBlock(byte[] in, int inOff, byte[] out, int outOff) {
                try {
                    // doFinal returns exactly one block and leaves the cipher ready for the next
                    byte[] block = ecb.doFinal(in, inOff, 16);
                    System.arraycopy(block, 0, out, outOff, 16);
                    return 16;
                } catch (GeneralSecurityException e) {
                    throw new IllegalStateException("HSM AES operation failed", e);
                }
            }
        });
        engine.init(wrap, new KeyParameter(new byte[16])); // placeholder, the real key is in 'ecb'
        return engine;
    }
}