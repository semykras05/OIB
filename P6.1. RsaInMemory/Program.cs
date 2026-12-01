using System;
using System.Text;

namespace RsaInMemoryApp
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Завдання 1: Асиметричне шифрування RSA (ключі в пам'яті) ===\n");

            const string originalMessage = "Конфіденційне повідомлення студента групи МІТ-21 (Лабораторна №6, RSA).";
            byte[] plainBytes = Encoding.UTF8.GetBytes(originalMessage);

            var rsa = new RsaInMemory();
            rsa.AssignNewKey(2048);

            byte[] encryptedBytes = rsa.EncryptData(plainBytes);
            byte[] decryptedBytes = rsa.DecryptData(encryptedBytes);
            string decryptedMessage = Encoding.UTF8.GetString(decryptedBytes);

            Console.WriteLine($"Розмір ключа:             2048 біт (OAEP-SHA256)");
            Console.WriteLine($"Модуль відкритого ключа:  {rsa.GetPublicKeyModulusPreview()}");
            Console.WriteLine($"Оригінальний текст:       {originalMessage}\n");
            Console.WriteLine($"Зашифровано (Base64):\n{Convert.ToBase64String(encryptedBytes)}\n");
            Console.WriteLine($"Розшифрований текст:      {decryptedMessage}");
            Console.WriteLine($"Збіг із оригіналом:       {originalMessage == decryptedMessage}");

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
