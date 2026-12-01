using System;
using System.Security.Cryptography;

namespace SaltedHashApp
{
    public class SaltedHash
    {
        // 1. Генерація криптографічно стійкої "солі" (за замовчуванням 32 байти)
        public static byte[] GenerateSalt(int length = 32)
        {
            byte[] salt = new byte[length];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }
            return salt;
        }

        // 2. Об'єднання байтів пароля та байтів "солі"
        private static byte[] Combine(byte[] passwordBytes, byte[] salt)
        {
            byte[] combined = new byte[passwordBytes.Length + salt.Length];
            Buffer.BlockCopy(passwordBytes, 0, combined, 0, passwordBytes.Length);
            Buffer.BlockCopy(salt, 0, combined, passwordBytes.Length, salt.Length);
            return combined;
        }

        // 3. Обчислення SHA-256 хешу від (пароль + сіль)
        public static byte[] HashPasswordWithSalt(byte[] passwordBytes, byte[] salt)
        {
            using (var sha256 = SHA256.Create())
            {
                byte[] combined = Combine(passwordBytes, salt);
                return sha256.ComputeHash(combined);
            }
        }
    }
}
