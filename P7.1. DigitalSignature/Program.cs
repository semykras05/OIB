using System;
using System.IO;
using System.Text;

namespace DigitalSignatureApp
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Лабораторна №7: Електронний цифровий підпис (RSA + SHA-256) ===\n");

            const string containerName = "Semykras_RSA2048_Container";
            var ds = new DigitalSignature(containerName);
            ds.EnsureKeyContainer(2048);

            string projectDir = Directory.Exists("P7.1. DigitalSignature")
                ? "P7.1. DigitalSignature"
                : Directory.GetCurrentDirectory();

            string publicKeyXmlPath = Path.Combine(projectDir, "Semykras.xml");
            ds.ExportPublicKeyXml(publicKeyXmlPath);

            Console.WriteLine($"Контейнер (секретний ключ): {ds.ContainerPath}");
            Console.WriteLine($"XML-файл (відкритий ключ):  {Path.GetFullPath(publicKeyXmlPath)}\n");

            // 1. Оригінальне повідомлення та формування ЕЦП
            string originalMessage = "Офіційний документ студента групи МІТ-21 Семикраса Євгенія (Лабораторна №7).";
            byte[] originalBytes = Encoding.UTF8.GetBytes(originalMessage);
            byte[] originalHash = DigitalSignature.ComputeSha256Hash(originalBytes);

            byte[] signature = ds.SignHash(originalHash);

            Console.WriteLine($"Повідомлення:         {originalMessage}");
            Console.WriteLine($"SHA-256 хеш (Base64): {Convert.ToBase64String(originalHash)}");
            Console.WriteLine($"ЕЦП RSA (Base64):\n{Convert.ToBase64String(signature)}\n");

            // Тест 1: Перевірка валідного підпису для незміненого документа
            bool isOriginalValid = DigitalSignature.VerifySignature(originalHash, signature, publicKeyXmlPath);
            Console.WriteLine($"[Тест 1] Перевірка оригінального повідомлення:  {(isOriginalValid ? "ПІДПИС ДІЙСНИЙ (True)" : "ПІДПИС НЕДІЙСНИЙ (False)")}");

            // Тест 2: Модифікація повідомлення після підписання (змінено 1 символ)
            string tamperedMessage = "Офіційний документ студента групи МІТ-21 Семикраса Євгенія (Лабораторна №8).";
            byte[] tamperedHash = DigitalSignature.ComputeSha256Hash(Encoding.UTF8.GetBytes(tamperedMessage));
            bool isTamperedValid = DigitalSignature.VerifySignature(tamperedHash, signature, publicKeyXmlPath);
            Console.WriteLine($"[Тест 2] Перевірка зміненого повідомлення:      {(isTamperedValid ? "ПІДПИС ДІЙСНИЙ (True)" : "ПІДПИС НЕДІЙСНИЙ (False)")}");

            // Тест 3: Пошкодження/підробка самого підпису (змінено 1 байт ЕЦП)
            byte[] fakeSignature = (byte[])signature.Clone();
            fakeSignature[0] ^= 0xFF;
            bool isFakeSigValid = DigitalSignature.VerifySignature(originalHash, fakeSignature, publicKeyXmlPath);
            Console.WriteLine($"[Тест 3] Перевірка пошкодженого підпису:        {(isFakeSigValid ? "ПІДПИС ДІЙСНИЙ (True)" : "ПІДПИС НЕДІЙСНИЙ (False)")}");

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
