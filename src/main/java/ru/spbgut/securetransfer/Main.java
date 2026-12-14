package ru.spbgut.securetransfer;

import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Scanner;
import java.util.logging.FileHandler;
import java.util.logging.Logger;

/** Command-line entry point for key generation, server and client modes. */
public final class Main {
    private static final Logger LOG = Logger.getLogger(Main.class.getName());
    private Main() { }

    /** Starts the application in interactive or command-line mode. */
    public static void main(String[] args) {
        configureLogging();
        try {
            if (args.length == 0) { interactive(); return; }
            switch (args[0].toLowerCase()) {
                case "keygen" -> {
                    if (args.length != 3) throw new IllegalArgumentException("keygen <directory> <alias>");
                    KeyManager.generate(args[1], args[2]);
                }
                case "server" -> {
                    if (args.length != 6) throw new IllegalArgumentException("server <port> <recipient-private.der> <trusted-rsa-public.der> <trusted-ed25519-public.der> <output-dir>");
                    int port = Integer.parseInt(args[1]);
                    PrivateKey recipient = KeyManager.loadPrivate(args[2], "RSA");
                    PublicKey rsa = KeyManager.loadPublic(args[3], "RSA");
                    PublicKey ed = KeyManager.loadPublic(args[4], "Ed25519");
                    TransferServer.listen(port, recipient, rsa, ed, Path.of(args[5]));
                }
                case "send" -> {
                    if (args.length != 9) throw new IllegalArgumentException("send <host> <port> <file> <recipient-public.der> <rsa-sign-private.der> <ed-sign-private.der> <AES_GCM|CHACHA20_POLY1305> <RSA_PSS|ED25519>");
                    String sig = args[8];
                    String enc = args[7];
                    PrivateKey signing = sig.equals(CryptoService.RSA_PSS)
                            ? KeyManager.loadPrivate(args[5], "RSA")
                            : KeyManager.loadPrivate(args[6], "Ed25519");
                    PublicKey recipient = KeyManager.loadPublic(args[4], "RSA");
                    TransferClient.send(args[1], Integer.parseInt(args[2]), Path.of(args[3]), recipient, signing, enc, sig);
                }
                default -> throw new IllegalArgumentException("Unknown command. Use keygen, server or send.");
            }
        } catch (Exception ex) {
            LOG.severe(ex.getClass().getSimpleName() + ": " + ex.getMessage());
            System.err.println("Use: java -jar secure-file-transfer.jar (interactive mode) or consult README.md");
            System.exit(1);
        }
    }

    private static void interactive() throws Exception {
        try (Scanner scanner = new Scanner(System.in)) {
            System.out.println("Secure File Transfer — choose mode: 1) key generation 2) server 3) send");
            java.util.stream.Stream.of("Encryption: AES_GCM, CHACHA20_POLY1305", "Signatures: RSA_PSS, ED25519")
                    .forEach(System.out::println);
            String mode = scanner.nextLine().trim();
            if (mode.equals("1")) {
                System.out.print("Key directory: "); String dir = scanner.nextLine();
                System.out.print("Alias: "); String alias = scanner.nextLine();
                KeyManager.generate(dir, alias);
            } else if (mode.equals("2")) {
                System.out.print("Port: "); int port = Integer.parseInt(scanner.nextLine());
                System.out.print("Recipient RSA private key: "); String priv = scanner.nextLine();
                System.out.print("Trusted sender RSA public key: "); String rsa = scanner.nextLine();
                System.out.print("Trusted sender Ed25519 public key: "); String ed = scanner.nextLine();
                System.out.print("Output directory: "); Path out = Path.of(scanner.nextLine());
                TransferServer.listen(port, KeyManager.loadPrivate(priv, "RSA"), KeyManager.loadPublic(rsa, "RSA"), KeyManager.loadPublic(ed, "Ed25519"), out);
            } else if (mode.equals("3")) {
                System.out.print("Server host: "); String host = scanner.nextLine();
                System.out.print("Server port: "); int port = Integer.parseInt(scanner.nextLine());
                System.out.print("File path: "); Path file = Path.of(scanner.nextLine());
                System.out.print("Recipient RSA public key: "); PublicKey recipient = KeyManager.loadPublic(scanner.nextLine(), "RSA");
                System.out.print("Sender RSA signing private key: "); String rsa = scanner.nextLine();
                System.out.print("Sender Ed25519 signing private key: "); String ed = scanner.nextLine();
                System.out.print("Encryption [1=AES_GCM, 2=CHACHA20_POLY1305]: "); String enc = choose(scanner.nextLine(), CryptoService.AES_GCM, CryptoService.CHACHA20_POLY1305);
                System.out.print("Signature [1=RSA_PSS, 2=ED25519]: "); String sig = choose(scanner.nextLine(), CryptoService.RSA_PSS, CryptoService.ED25519);
                PrivateKey signing = sig.equals(CryptoService.RSA_PSS) ? KeyManager.loadPrivate(rsa, "RSA") : KeyManager.loadPrivate(ed, "Ed25519");
                TransferClient.send(host, port, file, recipient, signing, enc, sig);
            } else throw new IllegalArgumentException("Unknown mode");
        }
    }

    /** Accepts the menu number or the algorithm name; never substitutes a default. */
    private static String choose(String input, String first, String second) {
        String value = input.trim();
        if (value.equals("1") || value.equalsIgnoreCase(first)) return first;
        if (value.equals("2") || value.equalsIgnoreCase(second)) return second;
        throw new IllegalArgumentException("Unknown algorithm: " + value);
    }

    private static void configureLogging() {
        try {
            Logger root = Logger.getLogger("");
            FileHandler file = new FileHandler("secure-transfer.log", true);
            file.setFormatter(new java.util.logging.SimpleFormatter());
            root.addHandler(file);
        } catch (Exception ex) { System.err.println("Could not configure file logging: " + ex.getMessage()); }
    }
}
