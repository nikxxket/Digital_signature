import java.io.*;
import java.security.*;

public class Verifier {

    public static void main(String[] args) {
        // Параметры по умолчанию
        String algorithm = "SHA1withDSA";
        String messageFile = "message.txt";
        String signatureFile = "signature.sig";
        String publicKeyFile = "public.key";

        // Обработка аргументов
        if (args.length > 0) algorithm = args[0];
        if (args.length > 1) messageFile = args[1];
        if (args.length > 2) signatureFile = args[2];
        if (args.length > 3) publicKeyFile = args[3];

        try {
            // 1. Загрузка публичного ключа
            PublicKey publicKey = Utils.loadPublicKey(publicKeyFile);
            System.out.println("Публичный ключ загружен из файла: " + publicKeyFile);
            System.out.println("Алгоритм публичного ключа: " + publicKey.getAlgorithm());

            // 2. Чтение сообщения
            byte[] message = readFile(messageFile);
            System.out.println("Сообщение прочитано, размер: " + message.length + " байт");

            // 3. Чтение подписи
            byte[] sigBytes = readFile(signatureFile);
            System.out.println("Подпись прочитана, размер: " + sigBytes.length + " байт");
            System.out.println("Подпись (hex): " + Utils.bytesToHex(sigBytes));

            // 4. Проверка подписи
            Signature signature = Signature.getInstance(algorithm);
            signature.initVerify(publicKey);
            signature.update(message);
            boolean verified = signature.verify(sigBytes);

            System.out.println("\nРезультат проверки: " + (verified ? "ПОДПИСЬ ВЕРНА" : "ПОДПИСЬ НЕВЕРНА"));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static byte[] readFile(String fileName) throws IOException {
        try (FileInputStream fis = new FileInputStream(fileName)) {
            return fis.readAllBytes();
        }
    }
}