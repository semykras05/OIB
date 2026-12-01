using System;
using System.IO;
using System.Security.Cryptography;

namespace RsaContainerApp
{
    public class RsaKeyContainer
    {
        private readonly string _containerName;
        private readonly string _containerPath;

        public RsaKeyContainer(string containerName)
        {
            _containerName = containerName;
            // Зберігаємо приватний контейнер у домашній папці користувача (поза Git-репозиторієм!)
            string containersDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".oib_rsa_containers");
            Directory.CreateDirectory(containersDir);
            _containerPath = Path.Combine(containersDir, $"{_containerName}.xml");
        }

        public string ContainerPath => _containerPath;
        public bool ContainerExists => File.Exists(_containerPath);

        // Створення нової пари ключів RSA-2048 і збереження в контейнері
        public void AssignNewKey(int keySize = 2048)
        {
            using var rsa = RSA.Create(keySize);
            string fullKeyXml = rsa.ToXmlString(includePrivateParameters: true);
            File.WriteAllText(_containerPath, fullKeyXml);
        }

        // Експорт ТІЛЬКИ відкритого ключа у файл *.xml (includePrivateParameters: false)
        public void ExportPublicKeyToXml(string publicKeyXmlPath)
        {
            EnsureContainerExists();
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(_containerPath));

            string publicKeyXml = rsa.ToXmlString(includePrivateParameters: false);

            // Додатковий захист від випадкового експорту закритого ключа
            if (publicKeyXml.Contains("<D>"))
                throw new InvalidOperationException("Помилка безпеки: файл містить параметри закритого ключа!");

            File.WriteAllText(publicKeyXmlPath, publicKeyXml);
        }

        // Шифрування даних за допомогою файлу відкритого ключа (*.xml)
        public static byte[] EncryptWithPublicKeyXml(
            string publicKeyXmlPath,
            byte[] dataToEncrypt,
            RSAEncryptionPadding? padding = null)
        {
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(publicKeyXmlPath));
            // За замовчуванням OaepSHA1 — повна сумісність із RSACryptoServiceProvider(..., fOAEP: true)
            return rsa.Encrypt(dataToEncrypt, padding ?? RSAEncryptionPadding.OaepSHA1);
        }

        // Розшифрування закритим ключем із контейнера (автопідбір режиму доповнення для сумісності)
        public (byte[] PlainBytes, string PaddingUsed) DecryptFromContainer(byte[] dataToDecrypt)
        {
            EnsureContainerExists();
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(_containerPath));

            (RSAEncryptionPadding Padding, string Name)[] paddings =
            {
                (RSAEncryptionPadding.OaepSHA1, "OAEP-SHA1"),
                (RSAEncryptionPadding.OaepSHA256, "OAEP-SHA256"),
                (RSAEncryptionPadding.Pkcs1, "PKCS#1 v1.5")
            };

            foreach (var (pad, name) in paddings)
            {
                try
                {
                    byte[] decrypted = rsa.Decrypt(dataToDecrypt, pad);
                    return (decrypted, name);
                }
                catch (CryptographicException)
                {
                    // Пробуємо наступний режим доповнення
                }
            }

            throw new CryptographicException(
                "Не вдалося розшифрувати дані. Перевірте, що повідомлення зашифровано саме вашим відкритим ключем.");
        }

        public void DeleteContainer()
        {
            if (File.Exists(_containerPath))
                File.Delete(_containerPath);
        }

        private void EnsureContainerExists()
        {
            if (!File.Exists(_containerPath))
                throw new FileNotFoundException($"Контейнер ключів \"{_containerName}\" ще не створено. Спочатку виконайте пункт 1.");
        }
    }
}
