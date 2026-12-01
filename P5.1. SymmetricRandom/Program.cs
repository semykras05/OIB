using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SymmetricRandomApp
{
    internal class Program
    {
        // Криптографічно стійка генерація випадкових байтів для ключа та IV
        static byte[] GenerateRandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            RandomNumberGenerator.Fill(bytes);
            return bytes;
        }

        // Універсальне симетричне шифрування (CBC + PKCS7)
        static byte[] Encrypt(SymmetricAlgorithm algorithm, byte[] plainBytes, byte[] key, byte[] iv)
        {
            algorithm.Mode = CipherMode.CBC;
            algorithm.Padding = PaddingMode.PKCS7;
            algorithm.Key = key;
            algorithm.IV = iv;

            using var ms = new MemoryStream();
            using (var cs = new CryptoStream(ms, algorithm.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(plainBytes, 0, plainBytes.Length);
                cs.FlushFinalBlock();
            }
            return ms.ToArray();
        }

        // Універсальне симетричне розшифрування (CBC + PKCS7)
        static byte[] Decrypt(SymmetricAlgorithm algorithm, byte[] cipherBytes, byte[] key, byte[] iv)
        {
            algorithm.Mode = CipherMode.CBC;
            algorithm.Padding = PaddingMode.PKCS7;
            algorithm.Key = key;
            algorithm.IV = iv;

            using var ms = new MemoryStream();
            using (var cs = new CryptoStream(ms, algorithm.CreateDecryptor(), CryptoStreamMode.Write))
            {
                cs.Write(cipherBytes, 0, cipherBytes.Length);
                cs.FlushFinalBlock();
            }
            return ms.ToArray();
        }

        static void RunDemo(string title, SymmetricAlgorithm algorithm, int keySizeBytes, int ivSizeBytes, string message)
        {
            using (algorithm)
            {
                byte[] plainBytes = Encoding.UTF8.GetBytes(message);
                byte[] key = GenerateRandomBytes(keySizeBytes);
                byte[] iv = GenerateRandomBytes(ivSizeBytes);

                byte[] encrypted = Encrypt(algorithm, plainBytes, key, iv);
                byte[] decrypted = Decrypt(algorithm, encrypted, key, iv);
                string decryptedText = Encoding.UTF8.GetString(decrypted);

                Console.WriteLine($"--- {title} ---");
                Console.WriteLine($"  Ключ ({key.Length * 8} біт):      {Convert.ToBase64String(key)}");
                Console.WriteLine($"  IV   ({iv.Length * 8} біт):      {Convert.ToBase64String(iv)}");
                Console.WriteLine($"  Зашифровано (Base64): {Convert.ToBase64String(encrypted)}");
                Console.WriteLine($"  Розшифровано:         {decryptedText}");
                Console.WriteLine($"  Збіг із оригіналом:   {message == decryptedText}\n");
            }
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            const string originalMessage = "Конфіденційне повідомлення студента групи МІТ-21 (Лабораторна №5).";

            Console.WriteLine("=== Симетричне шифрування (випадковий ключ та IV) ===\n");
            Console.WriteLine($"Оригінальний текст: {originalMessage}\n");

            // 1. DES: ключ 64 біт (8 байт), IV 64 біт (8 байт)
            RunDemo("DES", DES.Create(), 8, 8, originalMessage);

            // 2. Triple-DES (3DES): ключ 192 біт (24 байти), IV 64 біт (8 байт)
            RunDemo("Triple-DES (3DES)", TripleDES.Create(), 24, 8, originalMessage);

            // 3. AES: ключ 256 біт (32 байти), IV 128 біт (16 байт)
            RunDemo("AES-256", Aes.Create(), 32, 16, originalMessage);

            Console.WriteLine("Натисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
