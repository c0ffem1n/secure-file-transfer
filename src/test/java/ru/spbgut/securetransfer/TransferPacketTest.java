package ru.spbgut.securetransfer;

import org.junit.jupiter.api.Test;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import static org.junit.jupiter.api.Assertions.*;

class TransferPacketTest {
    private TransferPacket validPacket() {
        return new TransferPacket("sample.txt", CryptoService.AES_GCM, CryptoService.ED25519,
                new byte[12], new byte[384], new byte[16], new byte[64]);
    }

    private byte[] serialize(TransferPacket packet) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        packet.writeTo(new DataOutputStream(bytes));
        return bytes.toByteArray();
    }

    @Test void packetRoundTrip() throws Exception {
        TransferPacket source = validPacket();
        TransferPacket restored = TransferPacket.readFrom(new DataInputStream(
                new ByteArrayInputStream(serialize(source))));
        assertEquals(source.fileName(), restored.fileName());
        assertArrayEquals(source.nonce(), restored.nonce());
        assertArrayEquals(source.ciphertext(), restored.ciphertext());
    }

    @Test void trailingBytesAreRejected() throws Exception {
        byte[] valid = serialize(validPacket());
        byte[] withTail = java.util.Arrays.copyOf(valid, valid.length + 1);
        withTail[withTail.length - 1] = 0x55;
        assertThrows(IOException.class, () -> TransferPacket.readFrom(
                new DataInputStream(new ByteArrayInputStream(withTail))));
    }

    @Test void declaredLargeFieldWithoutPayloadDoesNotPreallocateFullLength() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeInt(0x53465431);
            out.writeUTF("large.bin");
            out.writeUTF(CryptoService.AES_GCM);
            out.writeUTF(CryptoService.ED25519);
            out.writeInt(12); out.write(new byte[12]);
            out.writeInt(0);
            out.writeInt(100 * 1024 * 1024 + 16);
            // Deliberately omit the declared ciphertext bytes.
        }
        assertThrows(EOFException.class, () -> TransferPacket.readFrom(
                new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()))));
    }

    @Test void truncatedLengthPrefixedFieldIsRejected() throws Exception {
        byte[] valid = serialize(validPacket());
        byte[] truncated = java.util.Arrays.copyOf(valid, valid.length - 1);
        assertThrows(EOFException.class, () -> TransferPacket.readFrom(
                new DataInputStream(new ByteArrayInputStream(truncated))));
    }
}
