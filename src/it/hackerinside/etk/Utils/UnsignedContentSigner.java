package it.hackerinside.etk.Utils;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;

/**
 * ContentSigner implementation for unsigned X.509 certificates as defined
 * by RFC 9925.
 *
 * Uses id-alg-unsigned as the signature algorithm, with absent parameters
 * and an empty signature value.
 * 
 * <a href="https://www.rfc-editor.org/rfc/rfc9925.html">Unsigned X.509 Certificates</a>
 */
public class UnsignedContentSigner implements ContentSigner {
	/** id-alg-unsigned, RFC 9925 */
	public static final ASN1ObjectIdentifier OID = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.36");
	
    // AlgorithmIdentifier(oid) leaves parameters ABSENT (not NULL), as the RFC requires
    private static final AlgorithmIdentifier ALG_ID = new AlgorithmIdentifier(OID);
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    @Override public AlgorithmIdentifier getAlgorithmIdentifier() { return ALG_ID; }
    @Override public OutputStream getOutputStream() { return out; }
    @Override public byte[] getSignature() { return new byte[0]; } // zero-length BIT STRING
}
