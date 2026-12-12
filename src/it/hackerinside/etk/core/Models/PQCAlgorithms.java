package it.hackerinside.etk.core.Models;

import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;

/**
 * Enumeration of Post-Quantum Cryptography (PQC) algorithms
 * @author Francesco Valentini
 */
public enum PQCAlgorithms {
	
	// -----------------------------
	// ML-KEM (KEM)
	// -----------------------------
    ML_KEM_87("ML-KEM", "ML-KEM-1024",MLKEMParameterSpec.ml_kem_1024, false, "2.16.840.1.101.3.4.4.3"),
	ML_KEM_65("ML-KEM", "ML-KEM-768", MLKEMParameterSpec.ml_kem_768, false, "2.16.840.1.101.3.4.4.2"),
    ML_KEM_44("ML-KEM", "ML-KEM-512", MLKEMParameterSpec.ml_kem_512, false, "2.16.840.1.101.3.4.4.1"),
	
    // -----------------------------
    //  ML-KEM (KEM) HYBRID SCHEMES
    // -----------------------------
    /*
     * TEMPORARILY DISABLED
     *
     * Composite ML-KEM algorithms are currently based on
     * draft-ietf-lamps-pq-composite-kem-24, which has not yet
     * been published as a final RFC.
     
    ML_KEM_768_RSA_4096_SHA3_256("MLKEM768-RSA4096-SHA3-256", "MLKEM768-RSA4096-SHA3-256", null, false, "1.3.6.1.5.5.7.6.57"),
    ML_KEM_768_ECDH_P384_SHA3_256("MLKEM768-ECDH-P384-SHA3-256", "MLKEM768-ECDH-P384-SHA3-256", null, false, "1.3.6.1.5.5.7.6.60"),
    ML_KEM_1024_ECDH_P384_SHA3_256("MLKEM1024-ECDH-P384-SHA3-256", "MLKEM1024-ECDH-P384-SHA3-256", null, false, "1.3.6.1.5.5.7.6.63"),
    ML_KEM_1024_ECDH_BRAINPOOL_P384_SHA3_256("MLKEM1024-ECDH-brainpoolP384r1-SHA3-256", "MLKEM1024-ECDH-brainpoolP384r1-SHA3-256", null, false, "1.3.6.1.5.5.7.6.64"),
    ML_KEM_1024_X448_SHA3_256("MLKEM1024-X448-SHA3-256", "MLKEM1024-X448-SHA3-256", null, false, "1.3.6.1.5.5.7.6.65"),
    ML_KEM_1024_ECDH_P521_SHA3_256("MLKEM1024-ECDH-P521-SHA3-256", "MLKEM1024-ECDH-P521-SHA3-256", null, false, "1.3.6.1.5.5.7.6.66"),
    */
    // -----------------------------
    // ML-DSA (DSA)
    // -----------------------------
    ML_DSA_87("ML-DSA", "ML-DSA-87", MLDSAParameterSpec.ml_dsa_87, true,"2.16.840.1.101.3.4.3.19"),
    ML_DSA_65("ML-DSA", "ML-DSA-65", MLDSAParameterSpec.ml_dsa_65, true,"2.16.840.1.101.3.4.3.18"),
    ML_DSA_44("ML-DSA", "ML-DSA-44", MLDSAParameterSpec.ml_dsa_44, true,"2.16.840.1.101.3.4.3.17"),
    
    // -----------------------------
    // SLH-DSA / SPHINCS+ (DSA)
    // -----------------------------
    SLH_DSA_256S("SLH-DSA", "SLH-DSA-SHAKE-256s", SLHDSAParameterSpec.slh_dsa_shake_256s, true, "2.16.840.1.101.3.4.3.30"),
    SLH_DSA_256F("SLH-DSA", "SLH-DSA-SHAKE-256f", SLHDSAParameterSpec.slh_dsa_shake_256f, true, "2.16.840.1.101.3.4.3.31"),
    SLH_DSA_192S("SLH-DSA", "SLH-DSA-SHAKE-192s", SLHDSAParameterSpec.slh_dsa_shake_192s, true, "2.16.840.1.101.3.4.3.28"),
    SLH_DSA_192F("SLH-DSA", "SLH-DSA-SHAKE-192f", SLHDSAParameterSpec.slh_dsa_shake_192f, true, "2.16.840.1.101.3.4.3.29"),
    SLH_DSA_128S("SLH-DSA", "SLH-DSA-SHAKE-128s", SLHDSAParameterSpec.slh_dsa_shake_128s, true, "2.16.840.1.101.3.4.3.26"),
    SLH_DSA_128F("SLH-DSA", "SLH-DSA-SHAKE-128f", SLHDSAParameterSpec.slh_dsa_shake_128f, true, "2.16.840.1.101.3.4.3.27"),
    
    // -----------------------------
    //  ML-DSA (DSA) HYBRID SCHEMES
    // RFC 10073 - Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure 
    // -----------------------------
    ML_DSA_87_ECDSA_P521_SHA512("MLDSA87-ECDSA-P521-SHA512", "MLDSA87-ECDSA-P521-SHA512", null, true, "1.3.6.1.5.5.7.6.54"),
	ML_DSA_87_ECDSA_BRAINPOOL_P384_SHA512("MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", null, true, "1.3.6.1.5.5.7.6.50"),
	ML_DSA_87_ECDSA_P384_SHA512("MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512", null, true, "1.3.6.1.5.5.7.6.49"),
    ML_DSA_65_ECDSA_P384_SHA512("MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-P384-SHA512", null, true, "1.3.6.1.5.5.7.6.46");
    
	
	/**
     * The algorithm used for key pair generation.
     */
	public final String keyPairAlgorithm;
    /**
     * The string identifier used in the BouncyCastle (BC) API for this algorithm.
     */
    public final String bcName;
    /**
     * The set of parameters specific to this PQC algorithm.
     */
    public final AlgorithmParameterSpec params;
    
    /**
     * Flag indicating whether this algorithm supports signing operations.
     */
    public final boolean canSign;
    
    public final String oid;


    /**
     * Constructs a PQCAlgorithm enum constant with the given parameters.
     * 
     * @param keyPairAlgorithm the algorithm used for key pair generation
     * @param bcName the string identifier used in the BouncyCastle API for the algorithm
     * @param params the parameter specifications for this algorithm
     * @param canSign true if the algorithm supports signing, false otherwise
     */
    PQCAlgorithms(String keyPairAlgorithm, String bcName, AlgorithmParameterSpec params, boolean canSign, String oid) {
        this.keyPairAlgorithm = keyPairAlgorithm;
        this.bcName = bcName;
        this.params = params;
        this.canSign = canSign;
        this.oid = oid;
    }
    
    /**
     * Converts a string value to its corresponding PQCAlgorithms enum constant.
     * 
     * @param algorithm the string representation of the PQC BC algorithm (case-insensitive)
     * @return the PQCAlgorithms enum constant matching the provided algorithm name
     * @throws IllegalArgumentException if the provided algorithm name doesn't match any supported algorithm
     */
    public static PQCAlgorithms fromString(String algorithm) {
        for (PQCAlgorithms alg : PQCAlgorithms.values()) {
            if (alg.bcName.equalsIgnoreCase(algorithm)) {
                return alg;
            }
        }
        throw new IllegalArgumentException("Invalid PQC Algorithm: " + algorithm);
    }
    
    public static boolean isPQC(String algorithm) {
        for (PQCAlgorithms alg : PQCAlgorithms.values()) {
            if (alg.bcName.equalsIgnoreCase(algorithm) || alg.keyPairAlgorithm.equalsIgnoreCase(algorithm)) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * Checks whether an X.509 certificate uses a supported PQC algorithm.
     *
     * @param cert the X509 certificate
     * @return true if the certificate uses a supported PQC algorithm
     */
    public static boolean isPQC(X509Certificate cert) {
        return fromCertificate(cert) != null;
    }
    
    /**
     * Returns the string identifier used in the BouncyCastle API for this algorithm.
     * 
     * @return the BC name of the algorithm
     */
    @Override
    public String toString() {
    	return this.bcName;
    }
    
    /**
     * Resolves a PQC algorithm from its ASN.1 object identifier (OID).
     *
     * @param oid the ASN.1 object identifier
     * @return the matching PQCAlgorithms enum, or null if not found
     */
    public static PQCAlgorithms fromOID(ASN1ObjectIdentifier oid) {
        String id = oid.getId();

        for (PQCAlgorithms alg : PQCAlgorithms.values()) {
            if (alg.oid != null && alg.oid.equals(id)) {
                return alg;
            }
        }
        return null;
    }
    

	/**
	 * Extracts the PQC algorithm used in an X.509 certificate.
	 * <p>
	 * First attempts resolution via the public key OID, then falls back
	 * to matching the provider-specific algorithm name if the OID is PQC.
	 *
	 * @param cert the X509 certificate
	 * @return the matching PQCAlgorithms enum, or null if not identified
	 */
    public static PQCAlgorithms fromCertificate(X509Certificate cert) {

        SubjectPublicKeyInfo spki =
            SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded());

        ASN1ObjectIdentifier oid = spki.getAlgorithm().getAlgorithm();

        String id = oid.getId();

        // OID
        PQCAlgorithms pqc = fromOID(oid);
        if (pqc != null) return pqc;

        // fallback
        if (isPQC(id)) {
            for (PQCAlgorithms alg : values()) {
                if (alg.bcName.equalsIgnoreCase(cert.getPublicKey().getAlgorithm())) {
                    return alg;
                }
            }
        }

        return null;
    }
    /**
     * Returns a set of ML-KEM only algorithms
     * @return Returns a set of ML-KEM only algorithms
     */
    public static Set<ASN1ObjectIdentifier> getPureKems(){
    	return Set.of(
                NISTObjectIdentifiers.id_alg_ml_kem_512,
                NISTObjectIdentifiers.id_alg_ml_kem_768,
                NISTObjectIdentifiers.id_alg_ml_kem_1024);
    }
}
