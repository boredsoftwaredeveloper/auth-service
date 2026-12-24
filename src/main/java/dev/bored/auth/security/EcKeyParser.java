package dev.bored.auth.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * Turns a PKCS#8 PEM private key into a signing {@link ECKey} (P-256, ES256). The public half is derived from
 * the private scalar, so the secret only has to hold one value. The key id is the RFC 7638 thumbprint, which is
 * stable for a given key and changes on rotation.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public final class EcKeyParser {

    private static final String PEM_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PEM_FOOTER = "-----END PRIVATE KEY-----";

    private EcKeyParser() {
    }

    /**
     * @param pkcs8Pem PEM text of an EC P-256 private key in PKCS#8 form
     * @return the signing key with its public half and thumbprint key id
     * @throws IllegalArgumentException if the text is not a usable P-256 private key (the message never echoes key material)
     */
    public static ECKey parse(String pkcs8Pem) {
        try {
            byte[] der = Base64.getMimeDecoder().decode(pkcs8Pem.replace(PEM_HEADER, "").replace(PEM_FOOTER, "").trim());
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            ECPrivateKey privateKey = (ECPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
            ECParameterSpec params = privateKey.getParams();
            if (!Curve.P_256.equals(Curve.forECParameterSpec(params))) {
                throw new IllegalArgumentException("Signing key must be an EC P-256 key");
            }
            ECPublicKey publicKey = (ECPublicKey) keyFactory.generatePublic(
                    new ECPublicKeySpec(publicPoint(privateKey.getS()), params));
            return new ECKey.Builder(Curve.P_256, publicKey)
                    .privateKey(privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256)
                    .keyIDFromThumbprint()
                    .build();
        } catch (GeneralSecurityException | JOSEException | ClassCastException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Signing key is not a valid PKCS#8 EC P-256 private key", e);
        }
    }

    /** Public point Q = d * G on P-256. */
    private static ECPoint publicPoint(BigInteger privateScalar) {
        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec("secp256r1");
        org.bouncycastle.math.ec.ECPoint q = spec.getG().multiply(privateScalar).normalize();
        return new ECPoint(q.getAffineXCoord().toBigInteger(), q.getAffineYCoord().toBigInteger());
    }
}
