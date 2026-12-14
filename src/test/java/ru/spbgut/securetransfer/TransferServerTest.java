package ru.spbgut.securetransfer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.SecretKey;
import static org.junit.jupiter.api.Assertions.*;

class TransferServerTest {
    @TempDir Path temp;

    @Test void identicalSignedPacketIsRejectedOnSecondAttempt() throws Exception {
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048);
        KeyPair recipient = rsaGenerator.generateKeyPair();
        KeyPair sender = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        SecretKey contentKey = CryptoService.createContentKey(CryptoService.AES_GCM);
        byte[] nonce = CryptoService.newNonce();
        byte[] cipher = CryptoService.encrypt("test".getBytes(StandardCharsets.UTF_8), contentKey, CryptoService.AES_GCM, nonce);
        byte[] wrapped = CryptoService.wrapKey(contentKey, recipient.getPublic());
        TransferPacket unsigned = new TransferPacket("replay.txt", CryptoService.AES_GCM,
                CryptoService.ED25519, nonce, wrapped, cipher, new byte[0]);
        byte[] signature = CryptoService.sign(unsigned.signedData(), sender.getPrivate(), CryptoService.ED25519);
        TransferPacket packet = new TransferPacket(unsigned.fileName(), unsigned.encryptionAlgorithm(),
                unsigned.signatureAlgorithm(), nonce, wrapped, cipher, signature);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        packet.writeTo(new DataOutputStream(bytes));
        byte[] wire = bytes.toByteArray();

        TransferServer.receive(new DataInputStream(new ByteArrayInputStream(wire)), recipient.getPrivate(),
                null, sender.getPublic(), temp);
        assertArrayEquals("test".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(temp.resolve("replay.txt")));
        assertThrows(SecurityException.class, () -> TransferServer.receive(
                new DataInputStream(new ByteArrayInputStream(wire)), recipient.getPrivate(),
                null, sender.getPublic(), temp));
    }
}
