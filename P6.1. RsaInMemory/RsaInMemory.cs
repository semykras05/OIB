using System;
using System.Security.Cryptography;

namespace RsaInMemoryApp
{
    public class RsaInMemory
    {
        // Пара ключів зберігається лише в оперативній пам'яті (RSAParameters)
        private RSAParameters _publicKey;
        private RSAParameters _privateKey;

        // Генерація нової пари ключів RSA (2048 біт)
        public void AssignNewKey(int keySize = 2048)
        {
            using var rsa = RSA.Create(keySize);
            _publicKey = rsa.ExportParameters(includePrivateParameters: false);
            _privateKey = rsa.ExportParameters(includePrivateParameters: true);
        }

        // Шифрування відкритим ключем
        public byte[] EncryptData(byte[] dataToEncrypt)
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(_publicKey);
            return rsa.Encrypt(dataToEncrypt, RSAEncryptionPadding.OaepSHA256);
        }

        // Розшифрування закритим ключем
        public byte[] DecryptData(byte[] dataToDecrypt)
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(_privateKey);
            return rsa.Decrypt(dataToDecrypt, RSAEncryptionPadding.OaepSHA256);
        }

        public string GetPublicKeyModulusPreview()
        {
            return _publicKey.Modulus != null
                ? Convert.ToBase64String(_publicKey.Modulus)[..44] + "..."
                : "";
        }
    }
}
