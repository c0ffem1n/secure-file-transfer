package ru.spbgut.securetransfer;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** Provides file encryption, key wrapping and digital-signature operations. */
public final class CryptoService {
    public static final String AES_GCM = "AES_GCM";
    public static final String CHACHA20_POLY1305 = "CHACHA20_POLY1305";
    public static final String RSA_PSS = "RSA_PSS";
    public static final String ED25519 = "ED25519";
    private static final int NONCE_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;

    private CryptoService() { }

    /** Creates a random 256-bit content-encryption key. */
    public static SecretKey createContentKey(String algorithm) throws GeneralSecurityException {
        if (AES_GCM.equals(algorithm)) {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            return generator.generateKey();
        }
        if (CHACHA20_POLY1305.equals(algorithm)) {
            byte[] key = new byte[32];
            SecureRandom.getInstanceStrong().nextBytes(key);
            return new SecretKeySpec(key, "ChaCha20");
        }
        throw new GeneralSecurityException("Unsupported encryption algorithm: " + algorithm);
    }

    /** Encrypts content with an authenticated-encryption algorithm. */
    public static byte[] encrypt(byte[] plain, SecretKey key, String algorithm, byte[] nonce)
            throws GeneralSecurityException {
        requireNonce(nonce);
        Cipher cipher;
        if (AES_GCM.equals(algorithm)) {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        } else if (CHACHA20_POLY1305.equals(algorithm)) {
            cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce));
        } else {
            throw new GeneralSecurityException("Unsupported encryption algorithm: " + algorithm);
        }
        return cipher.doFinal(plain);
    }

    /** Decrypts and authenticates content; tampering causes an exception. */
    public static byte[] decrypt(byte[] encrypted, SecretKey key, String algorithm, byte[] nonce)
            throws GeneralSecurityException {
        requireNonce(nonce);
        Cipher cipher;
        if (AES_GCM.equals(algorithm)) {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        } else if (CHACHA20_POLY1305.equals(algorithm)) {
            cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
        } else {
            throw new GeneralSecurityException("Unsupported encryption algorithm: " + algorithm);
        }
        return cipher.doFinal(encrypted);
    }

    /** Encrypts the content key for the recipient using RSA-OAEP with SHA-256. */
    public static byte[] wrapKey(SecretKey contentKey, PublicKey recipientKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, recipientKey, oaepParameters());
        return cipher.doFinal(contentKey.getEncoded());
    }

    /** Restores the content key using the recipient's RSA private key. */
    public static SecretKey unwrapKey(byte[] wrapped, PrivateKey recipientKey, String encryptionAlgorithm)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.DECRYPT_MODE, recipientKey, oaepParameters());
        byte[] raw = cipher.doFinal(wrapped);
        if (raw.length != 32) throw new GeneralSecurityException("Content key must be 256 bits");
        final String keyAlgorithm;
        if (AES_GCM.equals(encryptionAlgorithm)) keyAlgorithm = "AES";
        else if (CHACHA20_POLY1305.equals(encryptionAlgorithm)) keyAlgorithm = "ChaCha20";
        else throw new GeneralSecurityException("Unsupported encryption algorithm: " + encryptionAlgorithm);
        return new SecretKeySpec(raw, keyAlgorithm);
    }

    /** Signs a canonical transfer representation with the selected algorithm. */
    public static byte[] sign(byte[] data, PrivateKey key, String algorithm) throws GeneralSecurityException {
        Signature signature = signatureInstance(algorithm);
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }

    /** Verifies the sender's signature before decryption. */
    public static boolean verify(byte[] data, byte[] signed, PublicKey key, String algorithm)
            throws GeneralSecurityException {
        Signature signature = signatureInstance(algorithm);
        signature.initVerify(key);
        signature.update(data);
        return signature.verify(signed);
    }

    /** Generates a cryptographically random nonce of the required length. */
    public static byte[] newNonce() {
        byte[] nonce = new byte[NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    private static OAEPParameterSpec oaepParameters() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    }

    private static Signature signatureInstance(String algorithm) throws GeneralSecurityException {
        if (RSA_PSS.equals(algorithm)) {
            Signature signature = Signature.getInstance("RSASSA-PSS");
            signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            return signature;
        }
        if (ED25519.equals(algorithm)) return Signature.getInstance("Ed25519");
        throw new GeneralSecurityException("Unsupported signature algorithm: " + algorithm);
    }

    private static void requireNonce(byte[] nonce) throws GeneralSecurityException {
        if (nonce == null || nonce.length != NONCE_LENGTH) {
            throw new GeneralSecurityException("Nonce must contain exactly 12 bytes");
        }
    }
}
