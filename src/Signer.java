import java.io.*;
import java.security.*;

public class Signer {

    public static void main(String[] args) {

        // Параметры по умолчанию
        String algorithm = "SHA1withDSA";
        String messageFile = "message.txt";
        String keyStoreFile = "keystore.jks";
        String keyStorePassword = "password";
        String alias = "mykey";
        String signatureFile = "signature.sig";
        String publicKeyFile = "public.key";

        // Чтение аргументов командной строки
        if (args.length > 0) algorithm = args[0];
        if (args.length > 1) messageFile = args[1];
        if (args.length > 2) keyStoreFile = args[2];
        if (args.length > 3) keyStorePassword = args[3];
        if (args.length > 4) alias = args[4];
        if (args.length > 5) signatureFile = args[5];
        if (args.length > 6) publicKeyFile = args[6];

        try {
            // 1. Генерация ключевой пары
            System.out.println("Генерация ключевой пары для алгоритма: " + algorithm);
            KeyPair keyPair = generateKeyPair(algorithm);
            PrivateKey privateKey = keyPair.getPrivate();
            PublicKey publicKey = keyPair.getPublic();

            // Вывод информации о ключах
            System.out.println("Приватный ключ: " + privateKey.getAlgorithm() + ", формат: " + privateKey.getFormat());
            System.out.println("Публичный ключ: " + publicKey.getAlgorithm() + ", формат: " + publicKey.getFormat());

            // 2. Сохранение приватного ключа в KeyStore
            char[] pwdArray = keyStorePassword.toCharArray();
            Utils.savePrivateKeyToKeyStore(privateKey, pwdArray, alias, keyStoreFile);

            // 3. Сохранение публичного ключа в файл
            Utils.savePublicKey(publicKey, publicKeyFile);
            System.out.println("Публичный ключ сохранен в файл: " + publicKeyFile);

            // 4. Чтение сообщения из файла
            byte[] message = readFile(messageFile);
            System.out.println("Сообщение прочитано, размер: " + message.length + " байт");

            // 5. Создание подписи
            System.out.println("Создание подписи...");
            Signature signature = Signature.getInstance(algorithm);
            signature.initSign(privateKey, new SecureRandom());
            signature.update(message);
            byte[] sigBytes = signature.sign();
            System.out.println("Подпись создана, размер: " + sigBytes.length + " байт");

            // 6. Сохранение подписи в файл
            try (FileOutputStream fos = new FileOutputStream(signatureFile)) {
                fos.write(sigBytes);
            }
            System.out.println("Подпись сохранена в файл: " + signatureFile);

            // 7. Вывод подписи в шестнадцатеричном формате
            System.out.println("Подпись (hex): " + Utils.bytesToHex(sigBytes));

            System.out.println("\nГотово. Для проверки подписи используйте Verifier.");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static KeyPair generateKeyPair(String algorithm) throws Exception {
        String keyAlg = getKeyAlgorithm(algorithm);
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance(keyAlg);
        SecureRandom random = new SecureRandom();

        if ("DSA".equalsIgnoreCase(keyAlg)) {
            keyGen.initialize(1024, random);
        } else if ("RSA".equalsIgnoreCase(keyAlg)) {
            keyGen.initialize(2048, random);
        } else if ("EC".equalsIgnoreCase(keyAlg)) {
            keyGen.initialize(256, random);
        } else {
            keyGen.initialize(2048, random);
        }
        return keyGen.generateKeyPair();
    }

    private static String getKeyAlgorithm(String signAlg) {
        if (signAlg.toUpperCase().contains("DSA")) return "DSA";
        if (signAlg.toUpperCase().contains("RSA")) return "RSA";
        if (signAlg.toUpperCase().contains("EC")) return "EC";
        return "RSA";
    }

    private static byte[] readFile(String fileName) throws IOException {
        try (FileInputStream fis = new FileInputStream(fileName)) {
            return fis.readAllBytes();
        }
    }
}