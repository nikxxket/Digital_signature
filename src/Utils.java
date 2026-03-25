import java.io.*;
import java.security.*;

public class Utils {

    // Сохраняем приватный ключ в KeyStore
    public static void savePrivateKeyToKeyStore(PrivateKey privateKey, char[] password, String alias, String keyStoreFile) throws Exception {
        // Создаем хранилище ключей
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());

        // Загружаем хранилище (создаем новое)
        ks.load(null, password);

        // Сохраняем приватный ключ как SecretKeyEntry
        KeyStore.SecretKeyEntry secretKeyEntry = new KeyStore.SecretKeyEntry(
                new javax.crypto.spec.SecretKeySpec(privateKey.getEncoded(), privateKey.getAlgorithm())
        );
        KeyStore.ProtectionParameter protParam = new KeyStore.PasswordProtection(password);
        ks.setEntry(alias, secretKeyEntry, protParam);

        // Сохраняем хранилище в файл
        try (FileOutputStream fos = new FileOutputStream(keyStoreFile)) {
            ks.store(fos, password);
        }
        System.out.println("Приватный ключ сохранен в KeyStore: " + keyStoreFile);
    }

    // Загружаем приватный ключ из KeyStore
    public static PrivateKey loadPrivateKeyFromKeyStore(char[] password, String alias, String keyStoreFile) throws Exception {
        // Загружаем хранилище ключей
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        try (FileInputStream fis = new FileInputStream(keyStoreFile)) {
            ks.load(fis, password);
        }

        // Получаем запись с ключом
        KeyStore.ProtectionParameter protParam = new KeyStore.PasswordProtection(password);
        KeyStore.SecretKeyEntry secretKeyEntry = (KeyStore.SecretKeyEntry) ks.getEntry(alias, protParam);

        if (secretKeyEntry == null) {
            throw new Exception("Ключ с алиасом " + alias + " не найден");
        }

        // Преобразуем SecretKey обратно в PrivateKey
        Key secretKey = secretKeyEntry.getSecretKey();
        return new PrivateKey() {
            @Override
            public String getAlgorithm() {
                return secretKey.getAlgorithm();
            }

            @Override
            public String getFormat() {
                return secretKey.getFormat();
            }

            @Override
            public byte[] getEncoded() {
                return secretKey.getEncoded();
            }
        };
    }

    // Сохраняем публичный ключ в файл
    public static void savePublicKey(PublicKey publicKey, String fileName) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(fileName)) {
            fos.write(publicKey.getEncoded());
        }
    }

    // Загружаем публичный ключ из файла
    public static PublicKey loadPublicKey(String fileName) throws Exception {
        byte[] keyBytes;
        try (FileInputStream fis = new FileInputStream(fileName)) {
            keyBytes = fis.readAllBytes();
        }

        // Определяем алгоритм по содержимому ключа
        String algorithm = getAlgorithmFromKeyBytes(keyBytes);
        java.security.spec.X509EncodedKeySpec spec = new java.security.spec.X509EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        return kf.generatePublic(spec);
    }

    // Определяем алгоритм по байтам ключа
    private static String getAlgorithmFromKeyBytes(byte[] keyBytes) {
        String[] algorithms = {"RSA", "DSA", "EC"};
        for (String alg : algorithms) {
            try {
                java.security.spec.X509EncodedKeySpec spec = new java.security.spec.X509EncodedKeySpec(keyBytes);
                KeyFactory kf = KeyFactory.getInstance(alg);
                kf.generatePublic(spec);
                return alg;
            } catch (Exception e) {
                // Продолжаем пробовать
            }
        }
        return "RSA";
    }

    // Байты в шестнадцатеричную строку
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
}