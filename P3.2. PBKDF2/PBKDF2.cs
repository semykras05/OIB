using System;
using System.Security.Cryptography;

namespace Pbkdf2App
{
    public class PBKDF2
    {
        // Алгоритм хешування (MD5, SHA1, SHA256, SHA384, SHA512)
        public HashAlgorithmName Algorithm { get; set; }

        public PBKDF2(HashAlgorithmName algorithm)
        {
            Algorithm = algorithm;
        }

        // Генерація криптографічно стійкої солі (32 байти)
        public static byte[] GenerateSalt(int length = 32)
        {
            byte[] salt = new byte[length];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }
            return salt;
        }

        // Ефективна довжина хешу у байтах згідно з методичкою (стор. 11, 18)
        public static int GetHashLength(HashAlgorithmName algorithm)
        {
            if (algorithm == HashAlgorithmName.MD5) return 16;
            if (algorithm == HashAlgorithmName.SHA1) return 20;
            if (algorithm == HashAlgorithmName.SHA256) return 32;
            if (algorithm == HashAlgorithmName.SHA384) return 48;
            if (algorithm == HashAlgorithmName.SHA512) return 64;
            return 32;
        }

        // Обчислення хешу пароля за стандартом PBKDF2
        public byte[] HashPassword(byte[] passwordBytes, byte[] salt, int iterations)
        {
            int hashLength = GetHashLength(Algorithm);
            return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, Algorithm, hashLength);
        }
    }
}
