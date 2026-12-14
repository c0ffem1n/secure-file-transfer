package ru.spbgut.securetransfer;

import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.MessageDigest;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Accepts incoming packets, verifies their signatures and stores decrypted files. */
public final class TransferServer {
    private static final Logger LOG = Logger.getLogger(TransferServer.class.getName());
    private static final int MAX_FILE_SIZE = 100 * 1024 * 1024;
    private TransferServer() { }

    /** Starts a sequential server; each accepted connection carries one file. */
    public static void listen(int port, PrivateKey recipientKey, PublicKey trustedRsa,
                              PublicKey trustedEd, Path outputDirectory) throws Exception {
        Files.createDirectories(outputDirectory);
        ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor();
        try (ServerSocket server = new ServerSocket(port)) {
            LOG.info("Server listening on port " + port);
            while (!Thread.currentThread().isInterrupted()) {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(30_000);
                    // Total time limit: SoTimeout alone does not stop a client that sends one byte at a time.
                    ScheduledFuture<?> deadline = watchdog.schedule(() -> close(socket), 120, TimeUnit.SECONDS);
                    try {
                        handle(socket, recipientKey, trustedRsa, trustedEd, outputDirectory);
                    } finally {
                        deadline.cancel(false);
                    }
                } catch (IOException ex) {
                    LOG.log(Level.WARNING, "Connection error: " + ex.getMessage(), ex);
                }
            }
        } finally {
            watchdog.shutdownNow();
        }
    }

    private static void handle(Socket socket, PrivateKey recipientKey, PublicKey trustedRsa,
                               PublicKey trustedEd, Path outputDirectory) throws IOException {
        boolean accepted = false;
        try {
            receive(new DataInputStream(socket.getInputStream()), recipientKey, trustedRsa, trustedEd, outputDirectory);
            accepted = true;
        } catch (Exception | OutOfMemoryError ex) {
            LOG.log(Level.WARNING, "Transfer rejected: " + ex, ex);
        }
        DataOutputStream reply = new DataOutputStream(socket.getOutputStream());
        reply.writeBoolean(accepted);
        reply.flush();
    }

    private static String toHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] result = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            result[i * 2] = digits[value >>> 4];
            result[i * 2 + 1] = digits[value & 0x0f];
        }
        return new String(result);
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ex) {
            LOG.warning("Cannot close socket: " + ex.getMessage());
        }
    }

    /** Writes through a temporary file so that a failed write never leaves a partial result. */
    private static void saveNew(Path destination, byte[] data) throws IOException {
        Path temporary = Files.createTempFile(destination.getParent(), "upload-", ".part");
        try {
            Files.write(temporary, data);
            Files.move(temporary, destination); // fails if the destination already exists
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Validates signature, unwraps the content key, decrypts and safely stores the file. */
    public static Path receive(DataInputStream in, PrivateKey recipientKey, PublicKey trustedRsa,
                               PublicKey trustedEd, Path outputDirectory) throws Exception {
        TransferPacket packet = TransferPacket.readFrom(in);
        if (packet.ciphertext().length > MAX_FILE_SIZE + 32) throw new IllegalArgumentException("File is too large");
        PublicKey trustedKey = switch (packet.signatureAlgorithm()) {
            case CryptoService.RSA_PSS -> trustedRsa;
            case CryptoService.ED25519 -> trustedEd;
            default -> throw new SecurityException("Unknown signature algorithm");
        };
        if (trustedKey == null || !CryptoService.verify(packet.signedData(), packet.signature(), trustedKey, packet.signatureAlgorithm())) {
            throw new SecurityException("Digital signature verification failed");
        }
        // Persist a fingerprint of the authenticated packet before processing it. CREATE_NEW
        // makes the check atomic across concurrent server instances sharing this directory.
        Path base = outputDirectory.toAbsolutePath().normalize();
        Path replayDirectory = base.resolve(".replay");
        Files.createDirectories(replayDirectory);
        byte[] replayInput = packet.signedData();
        byte[] signature = packet.signature();
        byte[] fingerprintInput = new byte[replayInput.length + signature.length];
        System.arraycopy(replayInput, 0, fingerprintInput, 0, replayInput.length);
        System.arraycopy(signature, 0, fingerprintInput, replayInput.length, signature.length);
        String fingerprint = toHex(MessageDigest.getInstance("SHA-256").digest(fingerprintInput));
        try {
            Files.createFile(replayDirectory.resolve(fingerprint + ".seen"));
        } catch (java.nio.file.FileAlreadyExistsException ex) {
            throw new SecurityException("Replay rejected: this packet was already accepted");
        }
        SecretKey contentKey = CryptoService.unwrapKey(packet.wrappedKey(), recipientKey, packet.encryptionAlgorithm());
        byte[] plain = CryptoService.decrypt(packet.ciphertext(), contentKey, packet.encryptionAlgorithm(), packet.nonce());
        Path suppliedName = Path.of(packet.fileName()).getFileName();
        if (suppliedName == null) throw new SecurityException("Invalid file name");
        String safeName = suppliedName.toString().replaceAll("[^\\p{L}\\p{N}._-]", "_");
        if (safeName.isBlank() || safeName.equals(".") || safeName.equals("..")) throw new SecurityException("Unsafe file name");
        Path destination = base.resolve(safeName).normalize();
        if (!destination.getParent().equals(base)) {
            throw new SecurityException("Invalid destination path");
        }
        saveNew(destination, plain);
        LOG.info("Verified and received: " + destination);
        return destination;
    }
}
