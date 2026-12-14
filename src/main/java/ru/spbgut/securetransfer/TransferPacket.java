package ru.spbgut.securetransfer;

import java.io.*;

/** Immutable representation of the encrypted file and its signature. */
public record TransferPacket(String fileName, String encryptionAlgorithm, String signatureAlgorithm,
                             byte[] nonce, byte[] wrappedKey, byte[] ciphertext, byte[] signature) {
    private static final int MAGIC = 0x53465431; // SFT1
    private static final int MAX_FIELD = 100 * 1024 * 1024 + 16;

    /** Writes a packet using length-prefixed fields. */
    public void writeTo(DataOutputStream out) throws IOException {
        out.writeInt(MAGIC);
        out.writeUTF(fileName);
        out.writeUTF(encryptionAlgorithm);
        out.writeUTF(signatureAlgorithm);
        writeBytes(out, nonce);
        writeBytes(out, wrappedKey);
        writeBytes(out, ciphertext);
        writeBytes(out, signature);
        out.flush();
    }

    /** Reads and validates a packet from the network stream. */
    public static TransferPacket readFrom(DataInputStream in) throws IOException {
        if (in.readInt() != MAGIC) throw new IOException("Invalid protocol header");
        String name = in.readUTF();
        String enc = in.readUTF();
        String sig = in.readUTF();
        byte[] nonce = readBytes(in, 64);
        byte[] wrapped = readBytes(in, 16 * 1024);
        byte[] cipher = readBytes(in, MAX_FIELD);
        byte[] signature = readBytes(in, 16 * 1024);
        if (name.isBlank() || name.length() > 255) throw new IOException("Invalid file name");
        if (in.read() != -1) throw new IOException("Unexpected trailing bytes after packet");
        return new TransferPacket(name, enc, sig, nonce, wrapped, cipher, signature);
    }

    /** Serializes all authenticated metadata and ciphertext in a stable order. */
    public byte[] signedData() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeUTF(fileName);
            out.writeUTF(encryptionAlgorithm);
            out.writeUTF(signatureAlgorithm);
            writeBytes(out, nonce);
            writeBytes(out, wrappedKey);
            writeBytes(out, ciphertext);
        }
        return bytes.toByteArray();
    }

    private static void writeBytes(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    private static byte[] readBytes(DataInputStream in, int max) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > max) throw new IOException("Invalid field length: " + length);
        // Do not allocate the peer-declared length up front: a short malicious
        // packet must not force a large immediate allocation.
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(Math.min(length, 8192));
        byte[] chunk = new byte[8192];
        int remaining = length;
        while (remaining > 0) {
            int count = in.read(chunk, 0, Math.min(chunk.length, remaining));
            if (count < 0) throw new EOFException("Truncated field");
            if (count == 0) continue;
            buffer.write(chunk, 0, count);
            remaining -= count;
        }
        return buffer.toByteArray();
    }
}
