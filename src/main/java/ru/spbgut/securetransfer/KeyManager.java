package ru.spbgut.securetransfer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.spec.*;

/** Creates and loads the key material used by the sender and recipient. */
public final class KeyManager {
    private KeyManager() { }

    /** Creates RSA encryption and RSA/Ed25519 signing key pairs in the target directory. */
    public static void generate(String directory, String alias) throws GeneralSecurityException, IOException {
        if (alias == null || !alias.matches("[A-Za-z0-9_-]{1,40}")) {
            throw new IllegalArgumentException("Alias must contain 1-40 Latin letters, digits, underscore or hyphen");
        }
        Path dir = Path.of(directory).toAbsolutePath().normalize();
        Files.createDirectories(dir);
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        KeyPair encryption = rsa.generateKeyPair();
        KeyPair signingRsa = rsa.generateKeyPair();
        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519");
        KeyPair signingEd = ed.generateKeyPair();
        save(dir.resolve(alias + "-enc-private.der"), encryption.getPrivate().getEncoded());
        save(dir.resolve(alias + "-enc-public.der"), encryption.getPublic().getEncoded());
        save(dir.resolve(alias + "-sign-rsa-private.der"), signingRsa.getPrivate().getEncoded());
        save(dir.resolve(alias + "-sign-rsa-public.der"), signingRsa.getPublic().getEncoded());
        save(dir.resolve(alias + "-sign-ed25519-private.der"), signingEd.getPrivate().getEncoded());
        save(dir.resolve(alias + "-sign-ed25519-public.der"), signingEd.getPublic().getEncoded());
        System.out.println("Keys created in: " + dir);
        System.out.println("Keep *private.der files secret. Transfer public keys to the other party via a trusted channel.");
    }

    public static PrivateKey loadPrivate(String path, String algorithm) throws IOException, GeneralSecurityException {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        KeyFactory factory = KeyFactory.getInstance(algorithm);
        return factory.generatePrivate(new PKCS8EncodedKeySpec(bytes));
    }

    public static PublicKey loadPublic(String path, String algorithm) throws IOException, GeneralSecurityException {
        byte[] bytes = Files.readAllBytes(Path.of(path));
        KeyFactory factory = KeyFactory.getInstance(algorithm);
        return factory.generatePublic(new X509EncodedKeySpec(bytes));
    }

    private static void save(Path path, byte[] data) throws IOException {
        boolean privateKey = path.toString().endsWith("-private.der");
        boolean posix = path.getFileSystem().supportedFileAttributeViews().contains("posix");
        if (privateKey && posix) {
            // Apply restrictive permissions atomically at file creation, not after writing secrets.
            Files.createFile(path, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rw-------")));
            try {
                Files.write(path, data, StandardOpenOption.WRITE);
            } catch (IOException ex) {
                Files.deleteIfExists(path);
                throw ex;
            }
        } else {
            Files.write(path, data, StandardOpenOption.CREATE_NEW); // never overwrite existing keys
        }
    }
}
