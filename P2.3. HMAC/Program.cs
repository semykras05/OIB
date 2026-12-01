using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using SecureRnd; // Підключений проєкт з Лабораторної №1

namespace HmacApp
{
    internal class Program
    {
        static byte[] ComputeHmacMd5(byte[] data, byte[] key)
        {
            using (var hmac = new HMACMD5(key))
                return hmac.ComputeHash(data);
        }

        static byte[] ComputeHmacSha1(byte[] data, byte[] key)
        {
            using (var hmac = new HMACSHA1(key))
                return hmac.ComputeHash(data);
        }

        static byte[] ComputeHmacSha256(byte[] data, byte[] key)
        {
            using (var hmac = new HMACSHA256(key))
                return hmac.ComputeHash(data);
        }

        static byte[] ComputeHmacSha512(byte[] data, byte[] key)
        {
            using (var hmac = new HMACSHA512(key))
                return hmac.ComputeHash(data);
        }

        // Перевірка автентичності повідомлення за HMAC-SHA256
        static bool VerifyMessage(string message, byte[] key, byte[] receivedHmac)
        {
            byte[] messageBytes = Encoding.UTF8.GetBytes(message);
            byte[] computedHmac = ComputeHmacSha256(messageBytes, key);
            return computedHmac.SequenceEqual(receivedHmac);
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Автентифіковане хешування (HMAC) ===\n");

            // 1. Генеруємо 32-байтний (256-бітний) секретний ключ через проєкт з Лаби №1
            byte[] secretKey = SecureRandomGenerator.GenerateRndBytes(32);
            string originalMessage = "Важливе повідомлення для перевірки цілісності та автентичності.";
            byte[] messageBytes = Encoding.UTF8.GetBytes(originalMessage);

            Console.WriteLine($"Повідомлення:  {originalMessage}");
            Console.WriteLine($"Секретний ключ (Base64): {Convert.ToBase64String(secretKey)}\n");

            // 2. Обчислюємо HMAC усіма 4 алгоритмами (як на рис. 3 методички)
            byte[] hmacMd5 = ComputeHmacMd5(messageBytes, secretKey);
            byte[] hmacSha1 = ComputeHmacSha1(messageBytes, secretKey);
            byte[] hmacSha256 = ComputeHmacSha256(messageBytes, secretKey);
            byte[] hmacSha512 = ComputeHmacSha512(messageBytes, secretKey);

            Console.WriteLine($"MD5 HMAC    = {Convert.ToBase64String(hmacMd5)}");
            Console.WriteLine($"SHA1 HMAC   = {Convert.ToBase64String(hmacSha1)}");
            Console.WriteLine($"SHA256 HMAC = {Convert.ToBase64String(hmacSha256)}");
            Console.WriteLine($"SHA512 HMAC = {Convert.ToBase64String(hmacSha512)}\n");

            // 3. Перевірка автентичності повідомлення (3 сценарії)
            Console.WriteLine("=== Перевірка автентичності повідомлення (HMAC-SHA256) ===\n");

            // Сценарій 1: Оригінальне повідомлення і правильний ключ
            bool check1 = VerifyMessage(originalMessage, secretKey, hmacSha256);
            Console.WriteLine($"1. Оригінальне повідомлення + правильний ключ:  {(check1 ? "АВТЕНТИЧНЕ (OK)" : "ПІДРОБКА / ПОМИЛКА")}");

            // Сценарій 2: Повідомлення змінено (підмінено 1 символ)
            string tamperedMessage = "Важливе повідомлення для перевірки цілісності та автентичності!";
            bool check2 = VerifyMessage(tamperedMessage, secretKey, hmacSha256);
            Console.WriteLine($"2. Змінене повідомлення + правильний ключ:      {(check2 ? "АВТЕНТИЧНЕ (OK)" : "ПІДРОБКА / ПОМИЛКА")}");

            // Сценарій 3: Оригінальне повідомлення, але інший ключ
            byte[] wrongKey = SecureRandomGenerator.GenerateRndBytes(32);
            bool check3 = VerifyMessage(originalMessage, wrongKey, hmacSha256);
            Console.WriteLine($"3. Оригінальне повідомлення + чужий ключ:       {(check3 ? "АВТЕНТИЧНЕ (OK)" : "ПІДРОБКА / ПОМИЛКА")}");

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
