package it.hackerinside.etk.Utils;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.*;

/** Reports which algorithms a specific provider (e.g. SunPKCS11) offers. */
public final class CryptoSupport {

    private final Provider provider;

    public CryptoSupport(Provider provider) {
        if (provider == null) throw new IllegalArgumentException("provider is null");
        this.provider = provider;
    }

    /** Loads a PKCS#11 token from a SunPKCS11 config file (Java 9+). */
    public static CryptoSupport fromPkcs11Config(String configPath) {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) throw new IllegalStateException("SunPKCS11 is not available");
        return new CryptoSupport(base.configure(configPath));
    }

    public boolean cipher(String transformation) {
        return check(() -> Cipher.getInstance(transformation, provider));
    }

    public boolean keyGenerator(String algorithm) {
        return check(() -> KeyGenerator.getInstance(algorithm, provider));
    }

    /** Also checks that the key size (in bits) is accepted. */
    public boolean keyGenerator(String algorithm, int keySize) {
        return check(() -> KeyGenerator.getInstance(algorithm, provider).init(keySize));
    }

    public boolean keyPairGenerator(String algorithm) {
        return check(() -> KeyPairGenerator.getInstance(algorithm, provider));
    }

    public boolean keyAgreement(String algorithm) {
        return check(() -> KeyAgreement.getInstance(algorithm, provider));
    }

    public boolean signature(String algorithm) {
        return check(() -> Signature.getInstance(algorithm, provider));
    }

    /**
     * Generates a throwaway key pair to prove the curve really works.
     * A token may require login first, otherwise this returns false.
     */
    public boolean ecCurve(String curve) {
        return check(() -> {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", provider);
            kpg.initialize(new ECGenParameterSpec(curve));
            kpg.generateKeyPair();
        });
    }

    @FunctionalInterface
    private interface Probe {
        void run() throws Exception;
    }

    private static boolean check(Probe probe) {
        try {
            probe.run();
            return true;
        } catch (Exception e) {
            // Includes unchecked ProviderException / InvalidParameterException
            return false;
        }
    }
}