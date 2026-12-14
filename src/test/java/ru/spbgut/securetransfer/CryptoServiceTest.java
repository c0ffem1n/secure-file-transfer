package ru.spbgut.securetransfer;

import org.junit.jupiter.api.Test;
import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.*;
import static org.junit.jupiter.api.Assertions.*;

class CryptoServiceTest {
    private static final byte[] DATA = "hello secure world".getBytes(StandardCharsets.UTF_8);

    @Test void aesGcmRoundTrip() throws Exception {
        SecretKey key = CryptoService.createContentKey(CryptoService.AES_GCM);
        byte[] nonce = CryptoService.newNonce();
        byte[] encrypted = CryptoService.encrypt(DATA, key, CryptoService.AES_GCM, nonce);
        assertArrayEquals(DATA, CryptoService.decrypt(encrypted, key, CryptoService.AES_GCM, nonce));
    }

    @Test void chachaRoundTrip() throws Exception {
        SecretKey key = CryptoService.createContentKey(CryptoService.CHACHA20_POLY1305);
        byte[] nonce = CryptoService.newNonce();
        byte[] encrypted = CryptoService.encrypt(DATA, key, CryptoService.CHACHA20_POLY1305, nonce);
        assertArrayEquals(DATA, CryptoService.decrypt(encrypted, key, CryptoService.CHACHA20_POLY1305, nonce));
    }

    @Test void aesGcmRejectsModifiedCiphertext() throws Exception {
        SecretKey key = CryptoService.createContentKey(CryptoService.AES_GCM);
        byte[] nonce = CryptoService.newNonce();
        byte[] encrypted = CryptoService.encrypt(DATA, key, CryptoService.AES_GCM, nonce);
        encrypted[0] ^= 1;
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(encrypted, key, CryptoService.AES_GCM, nonce));
    }

    @Test void chachaRejectsModifiedCiphertext() throws Exception {
        SecretKey key = CryptoService.createContentKey(CryptoService.CHACHA20_POLY1305);
        byte[] nonce = CryptoService.newNonce();
        byte[] encrypted = CryptoService.encrypt(DATA, key, CryptoService.CHACHA20_POLY1305, nonce);
        encrypted[0] ^= 1;
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(encrypted, key, CryptoService.CHACHA20_POLY1305, nonce));
    }

    @Test void rsaOaepWrapUnwrap() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        SecretKey content = CryptoService.createContentKey(CryptoService.AES_GCM);
        byte[] wrapped = CryptoService.wrapKey(content, pair.getPublic());
        SecretKey restored = CryptoService.unwrapKey(wrapped, pair.getPrivate(), CryptoService.AES_GCM);
        assertArrayEquals(content.getEncoded(), restored.getEncoded());
    }

    @Test void rsaPssSignatureRoundTrip() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        byte[] signed = CryptoService.sign(DATA, pair.getPrivate(), CryptoService.RSA_PSS);
        assertTrue(CryptoService.verify(DATA, signed, pair.getPublic(), CryptoService.RSA_PSS));
        assertFalse(CryptoService.verify("changed".getBytes(StandardCharsets.UTF_8), signed, pair.getPublic(), CryptoService.RSA_PSS));
    }

    @Test void ed25519SignatureRoundTrip() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] signed = CryptoService.sign(DATA, pair.getPrivate(), CryptoService.ED25519);
        assertTrue(CryptoService.verify(DATA, signed, pair.getPublic(), CryptoService.ED25519));
        assertFalse(CryptoService.verify("changed".getBytes(StandardCharsets.UTF_8), signed, pair.getPublic(), CryptoService.ED25519));
    }

    @Test void nonceMustHaveTwelveBytes() {
        SecretKey key = assertDoesNotThrow(() -> CryptoService.createContentKey(CryptoService.AES_GCM));
        assertThrows(GeneralSecurityException.class,
                () -> CryptoService.encrypt(DATA, key, CryptoService.AES_GCM, new byte[8]));
    }
}
