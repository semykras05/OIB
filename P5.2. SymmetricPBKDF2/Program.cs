using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SymmetricPbkdf2App
{
    internal class Program
    {
        static byte[] GenerateSalt(int length = 32)
        {
            byte[] salt = new byte[length];
            RandomNumberGenerator.Fill(salt);
            return salt;
        }

        // Формування ключа та вектора ініціалізації (IV) із пароля та солі через Rfc2898DeriveBytes (PBKDF2)
        static (byte[] Key, byte[] IV) DeriveKeyAndIv(
            string password, byte[] salt, int iterations, int keySizeBytes, int ivSizeBytes)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                keySizeBytes + ivSizeBytes);

            byte[] key = derived[..keySizeBytes];
            byte[] iv = derived[keySizeBytes..(keySizeBytes + ivSizeBytes)];
            return (key, iv);
        }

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

        static void RunPbkdf2Demo(
            string title, SymmetricAlgorithm algorithm,
            int keySizeBytes, int ivSizeBytes,
            string message, string password, byte[] salt, int iterations)
        {
            using (algorithm)
            {
                byte[] plainBytes = Encoding.UTF8.GetBytes(message);

                // Генерація ключа та IV для шифрування
                Stopwatch sw = Stopwatch.StartNew();
                var (encKey, encIv) = DeriveKeyAndIv(password, salt, iterations, keySizeBytes, ivSizeBytes);
                byte[] encrypted = Encrypt(algorithm, plainBytes, encKey, encIv);
                sw.Stop();

                // Повторне отримання того ж ключа та IV з пароля і солі для розшифрування
                var (decKey, decIv) = DeriveKeyAndIv(password, salt, iterations, keySizeBytes, ivSizeBytes);
                byte[] decrypted = Decrypt(algorithm, encrypted, decKey, decIv);
                string decryptedText = Encoding.UTF8.GetString(decrypted);

                Console.WriteLine($"--- {title} (PBKDF2, {iterations} ітерацій) ---");
                Console.WriteLine($"  Отриманий ключ ({encKey.Length * 8} біт): {Convert.ToBase64String(encKey)}");
                Console.WriteLine($"  Отриманий IV   ({encIv.Length * 8} біт): {Convert.ToBase64String(encIv)}");
                Console.WriteLine($"  Зашифровано (Base64):   {Convert.ToBase64String(encrypted)}");
                Console.WriteLine($"  Розшифровано:           {decryptedText}");
                Console.WriteLine($"  Збіг із оригіналом:     {message == decryptedText} (час PBKDF2+шифр.: {sw.ElapsedMilliseconds} мс)\n");
            }
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Симетричне шифрування з генерацією ключа/IV через Rfc2898DeriveBytes ===\n");

            Console.Write("Введіть пароль (Enter = MySecretPass2026!): ");
            string password = Console.ReadLine() ?? "";
            if (string.IsNullOrWhiteSpace(password)) password = "MySecretPass2026!";

            Console.Write("Введіть номер варіанта (Enter = 16): ");
            string varInput = Console.ReadLine() ?? "";
            int variant = int.TryParse(varInput, out int v) && v > 0 ? v : 16;

            int iterations = variant * 10_000;
            byte[] salt = GenerateSalt(32);
            const string originalMessage = "Конфіденційне повідомлення студента групи МІТ-21 (Лабораторна №5).";

            Console.WriteLine($"\nВаріант: {variant} | Ітерацій PBKDF2: {iterations}");
            Console.WriteLine($"Пароль: {password}");
            Console.WriteLine($"Випадкова сіль (Base64): {Convert.ToBase64String(salt)}\n");

            RunPbkdf2Demo("DES", DES.Create(), 8, 8, originalMessage, password, salt, iterations);
            RunPbkdf2Demo("Triple-DES (3DES)", TripleDES.Create(), 24, 8, originalMessage, password, salt, iterations);
            RunPbkdf2Demo("AES-256", Aes.Create(), 32, 16, originalMessage, password, salt, iterations);

            // Додаткова перевірка: спроба розшифрування AES з невірним паролем
            using (var aes = Aes.Create())
            {
                var (goodKey, goodIv) = DeriveKeyAndIv(password, salt, iterations, 32, 16);
                byte[] cipher = Encrypt(aes, Encoding.UTF8.GetBytes(originalMessage), goodKey, goodIv);

                var (wrongKey, wrongIv) = DeriveKeyAndIv("WrongPassword!", salt, iterations, 32, 16);
                try
                {
                    Decrypt(aes, cipher, wrongKey, wrongIv);
                    Console.WriteLine("Розшифрування з невірним паролем: несподіваний успіх.");
                }
                catch (CryptographicException)
                {
                    Console.WriteLine("Перевірка з невірним паролем (AES): доступ заборонено (CryptographicException — невірний ключ).");
                }
            }

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
