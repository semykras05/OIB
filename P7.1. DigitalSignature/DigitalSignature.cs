using System;
using System.IO;
using System.Security.Cryptography;

namespace DigitalSignatureApp
{
    public class DigitalSignature
    {
        private readonly string _containerPath;

        public DigitalSignature(string containerName)
        {
            string containersDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".oib_rsa_containers");
            Directory.CreateDirectory(containersDir);
            _containerPath = Path.Combine(containersDir, $"{containerName}.xml");
        }

        public string ContainerPath => _containerPath;

        // Перевіряє наявність контейнера (якщо немає — створює нову пару ключів RSA-2048)
        public void EnsureKeyContainer(int keySize = 2048)
        {
            if (!File.Exists(_containerPath))
            {
                using var rsa = RSA.Create(keySize);
                File.WriteAllText(_containerPath, rsa.ToXmlString(includePrivateParameters: true));
            }
        }

        // Експорт відкритого ключа у XML-файл (без приватних параметрів)
        public void ExportPublicKeyXml(string publicKeyXmlPath)
        {
            EnsureKeyContainer();
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(_containerPath));
            File.WriteAllText(publicKeyXmlPath, rsa.ToXmlString(includePrivateParameters: false));
        }

        // Обчислення SHA-256 хеш-коду (відбитка) повідомлення
        public static byte[] ComputeSha256Hash(byte[] data)
        {
            return SHA256.HashData(data);
        }

        // Накладання ЕЦП: секретний ключ береться з контейнера
        public byte[] SignHash(byte[] hashOfDataToSign)
        {
            EnsureKeyContainer();
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(_containerPath));

            var rsaFormatter = new RSAPKCS1SignatureFormatter(rsa);
            rsaFormatter.SetHashAlgorithm(nameof(SHA256));

            return rsaFormatter.CreateSignature(hashOfDataToSign);
        }

        // Перевірка ЕЦП: відкритий ключ імпортується з XML-файлу
        public static bool VerifySignature(byte[] hashOfDataToVerify, byte[] signature, string publicKeyXmlPath)
        {
            using var rsa = RSA.Create();
            rsa.FromXmlString(File.ReadAllText(publicKeyXmlPath));

            var rsaDeformatter = new RSAPKCS1SignatureDeformatter(rsa);
            rsaDeformatter.SetHashAlgorithm(nameof(SHA256));

            return rsaDeformatter.VerifySignature(hashOfDataToVerify, signature);
        }
    }
}
