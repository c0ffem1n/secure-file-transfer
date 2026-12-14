package ru.spbgut.securetransfer;

import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.logging.Logger;

/** Encrypts, signs and sends one file to a listening server. */
public final class TransferClient {
    private static final Logger LOG = Logger.getLogger(TransferClient.class.getName());
    private static final int MAX_FILE_SIZE = 100 * 1024 * 1024;
    private TransferClient() { }

    /** Sends a file using the selected content-encryption and signature algorithms. */
    public static void send(String host, int port, Path file, PublicKey recipientKey,
                            PrivateKey signingKey, String encryption, String signature) throws Exception {
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) throw new IllegalArgumentException("File does not exist or cannot be read");
        long size = Files.size(file);
        if (size > MAX_FILE_SIZE) throw new IllegalArgumentException("Maximum supported file size is 100 MiB");
        byte[] plain = Files.readAllBytes(file);
        SecretKey contentKey = CryptoService.createContentKey(encryption);
        byte[] nonce = CryptoService.newNonce();
        byte[] encrypted = CryptoService.encrypt(plain, contentKey, encryption, nonce);
        byte[] wrapped = CryptoService.wrapKey(contentKey, recipientKey);
        Path fileName = file.getFileName();
        if (fileName == null) throw new IllegalArgumentException("Invalid file path");
        String safeName = fileName.toString();
        TransferPacket unsigned = new TransferPacket(safeName, encryption, signature, nonce, wrapped, encrypted, new byte[0]);
        byte[] signed = CryptoService.sign(unsigned.signedData(), signingKey, signature);
        TransferPacket packet = new TransferPacket(safeName, encryption, signature, nonce, wrapped, encrypted, signed);
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 10_000);
            socket.setSoTimeout(150_000);
            packet.writeTo(new DataOutputStream(socket.getOutputStream()));
            // Signal end of request so the server can reject trailing bytes before replying.
            socket.shutdownOutput();
            if (!new DataInputStream(socket.getInputStream()).readBoolean()) {
                throw new IOException("Server rejected the file, see the server log");
            }
        }
        LOG.info(() -> "File delivered: " + safeName + ", bytes=" + size + ", encryption=" + encryption + ", signature=" + signature);
    }
}
