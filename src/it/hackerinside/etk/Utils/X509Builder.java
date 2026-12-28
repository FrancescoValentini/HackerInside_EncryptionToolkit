package it.hackerinside.etk.Utils;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Calendar;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;


public class X509Builder {

    private static final String DEFAULT_PROVIDER = "BC";

    /**
     * Generate ECC KeyPairs using the default BC provider.
     *
     * @param curve the desired ECC curve
     */
    public static KeyPair generateECKeyPair(String curve) throws Exception {
        return generateECKeyPair(curve, Security.getProvider(DEFAULT_PROVIDER));
    }

    /**
     * Generate ECC KeyPairs using the specified provider.
     *
     * @param curve the desired ECC curve
     * @param provider the cryptographic provider
     */
    public static KeyPair generateECKeyPair(String curve, Provider provider) throws Exception {
        if (provider == null) provider = Security.getProvider(DEFAULT_PROVIDER);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", provider);
        kpg.initialize(new ECGenParameterSpec(curve), new SecureRandom());
        return kpg.generateKeyPair();
    }

    /**
     * Builds a self-signed certificate using default KeyUsage.
     */
    public static X509Certificate buildCertificate(
            String commonName,
            String countryCode,
            String state,
            int expDays,
            PublicKey pubk,
            PrivateKey privk) throws Exception {

        X500Name subject = new X500Name("CN=" + commonName + ", C=" + countryCode + ", ST=" + state);

        KeyUsage usage = new KeyUsage(
            KeyUsage.digitalSignature |
            KeyUsage.nonRepudiation |
            KeyUsage.keyAgreement
        );

        return buildCertificate(subject, expDays, usage, pubk, privk);
    }

    /**
     * Builds a self-signed certificate using explicit KeyUsage.
     */
    public static X509Certificate buildCertificate(
            String commonName,
            String countryCode,
            String state,
            int expDays,
            KeyUsage usage,
            PublicKey pubk,
            PrivateKey privk) throws Exception {

        X500Name subject = new X500Name("CN=" + commonName + ", C=" + countryCode + ", ST=" + state);

        return buildCertificate(subject, expDays, usage, pubk, privk);
    }
    /**
     * Builds a self-signed certificate using explicit KeyUsage.
     */
    public static X509Certificate buildCertificate(
            String commonName,
            String countryCode,
            String state,
            int expDays,
            KeyUsage usage,
            PublicKey pubk,
            PrivateKey privk,
            Provider provider) throws Exception {

        X500Name subject = new X500Name("CN=" + commonName + ", C=" + countryCode + ", ST=" + state);

        return buildCertificate(subject, expDays, usage, pubk, privk, provider);
    }

    /**
     * Builds a self-signed X.509 v3 certificate.
     * Uses BC as the default provider.
     */
    public static X509Certificate buildCertificate(
            X500Name subject,
            int expDays,
            KeyUsage usage,
            PublicKey pubk,
            PrivateKey privk) throws Exception {

        return buildCertificate(subject, expDays, usage, pubk, privk,Security.getProvider(DEFAULT_PROVIDER));
    }

    /**
     * Builds a self-signed X.509 v3 certificate using the specified provider.
     *
     * @param subject the X.500 distinguished name
     * @param expDays certificate validity in days
     * @param usage the KeyUsage extension
     * @param pubk the public key
     * @param privk the private signing key
     * @param provider the cryptographic provider (BC if null)
     */
    public static X509Certificate buildCertificate(
            X500Name subject,
            int expDays,
            KeyUsage usage,
            PublicKey pubk,
            PrivateKey privk,
            Provider provider) throws Exception {

        if (provider == null) provider = Security.getProvider(DEFAULT_PROVIDER);

        Date notBefore = new Date();

        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_YEAR, expDays);

        Date notAfter = cal.getTime();
        BigInteger serial = new BigInteger(64, new SecureRandom()).abs();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(subject,serial,notBefore,notAfter,subject,pubk);

        certBuilder.addExtension(Extension.keyUsage,true,usage);
        
        // End entity certificate
        certBuilder.addExtension(Extension.basicConstraints,true,new BasicConstraints(false));

        certBuilder.addExtension(Extension.subjectKeyIdentifier,false,X509Utils.calculateSubjectKeyIdentifier(pubk));

        ContentSigner signer = new JcaContentSignerBuilder("SHA384withECDSA")
            .setProvider(provider)
            .build(privk);

        return new JcaX509CertificateConverter()
            .setProvider(DEFAULT_PROVIDER)
            .getCertificate(certBuilder.build(signer));
    }
}
