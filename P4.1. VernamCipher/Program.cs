using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VernamCipherApp
{
    internal class Program
    {
        // Операція XOR (шифр Вернама): однакова і для шифрування, і для розшифрування
        static byte[] XorTransform(byte[] data, byte[] key)
        {
            byte[] result = new byte[data.Length];
            for (int i = 0; i < data.Length; i++)
            {
                result[i] = (byte)(data[i] ^ key[i % key.Length]);
            }
            return result;
        }

        // Генерація криптографічно стійкого одноразового ключа Вернама (довжина = довжині файлу)
        static byte[] GenerateRandomKey(int length)
        {
            byte[] key = new byte[length];
            RandomNumberGenerator.Fill(key);
            return key;
        }

        static string CleanPath(string input)
        {
            return input.Trim().Trim('\'', '"');
        }

        static void EncryptFile(string defaultFile)
        {
            Console.Write($"Введіть шлях до файлу для шифрування (Enter = {defaultFile}): ");
            string input = CleanPath(Console.ReadLine() ?? "");
            string filePath = string.IsNullOrEmpty(input) ? defaultFile : input;

            if (!File.Exists(filePath))
            {
                Console.WriteLine($"Помилка: файл \"{filePath}\" не знайдено.");
                return;
            }

            byte[] plainBytes = File.ReadAllBytes(filePath);

            Console.WriteLine("\nОберіть тип ключа:");
            Console.WriteLine("  1 — Згенерувати випадковий ключ Вернама (довжина = довжині файлу, зберегти в *.key)");
            Console.WriteLine("  2 — Ввести власний текстовий ключ");
            Console.Write("Ваш вибір (1/2): ");
            string keyChoice = (Console.ReadLine() ?? "1").Trim();

            byte[] keyBytes;
            string keyPath = Path.ChangeExtension(filePath, ".key");

            if (keyChoice == "2")
            {
                Console.Write("Введіть текстовий ключ: ");
                string keyText = Console.ReadLine() ?? "Mit21";
                keyBytes = Encoding.UTF8.GetBytes(keyText);
            }
            else
            {
                keyBytes = GenerateRandomKey(plainBytes.Length);
                File.WriteAllBytes(keyPath, keyBytes);
                Console.WriteLine($"Згенеровано одноразовий ключ ({keyBytes.Length} байт) -> {keyPath}");
            }

            // Шифрування і запис у ту саму папку з розширенням *.dat
            byte[] encryptedBytes = XorTransform(plainBytes, keyBytes);
            string encryptedPath = Path.ChangeExtension(filePath, ".dat");
            File.WriteAllBytes(encryptedPath, encryptedBytes);

            Console.WriteLine($"Файл успішно зашифровано -> {encryptedPath}");
            Console.WriteLine($"Перші байти шифротексту (Base64): {Convert.ToBase64String(encryptedBytes)}");
        }

        static void DecryptFile(string defaultDatFile)
        {
            Console.Write($"Введіть шлях до *.dat файлу (Enter = {defaultDatFile}): ");
            string input = CleanPath(Console.ReadLine() ?? "");
            string datPath = string.IsNullOrEmpty(input) ? defaultDatFile : input;

            if (!File.Exists(datPath))
            {
                Console.WriteLine($"Помилка: файл \"{datPath}\" не знайдено.");
                return;
            }

            byte[] encryptedBytes = File.ReadAllBytes(datPath);

            Console.WriteLine("\nОберіть спосіб задання ключа:");
            Console.WriteLine("  1 — Зчитати ключ із файлу *.key");
            Console.WriteLine("  2 — Ввести текстовий ключ вручну");
            Console.Write("Ваш вибір (1/2): ");
            string keyChoice = (Console.ReadLine() ?? "1").Trim();

            byte[] keyBytes;
            if (keyChoice == "2")
            {
                Console.Write("Введіть текстовий ключ: ");
                string keyText = Console.ReadLine() ?? "";
                keyBytes = Encoding.UTF8.GetBytes(keyText);
            }
            else
            {
                string defaultKeyPath = Path.ChangeExtension(datPath, ".key");
                Console.Write($"Шлях до файлу ключа (Enter = {defaultKeyPath}): ");
                string keyInput = CleanPath(Console.ReadLine() ?? "");
                string keyPath = string.IsNullOrEmpty(keyInput) ? defaultKeyPath : keyInput;

                if (!File.Exists(keyPath))
                {
                    Console.WriteLine($"Помилка: файл ключа \"{keyPath}\" не знайдено.");
                    return;
                }
                keyBytes = File.ReadAllBytes(keyPath);
            }

            // Розшифрування (повторний XOR)
            byte[] decryptedBytes = XorTransform(encryptedBytes, keyBytes);

            string folder = Path.GetDirectoryName(datPath) ?? "";
            string nameWithoutExt = Path.GetFileNameWithoutExtension(datPath);
            string decryptedPath = Path.Combine(folder, $"{nameWithoutExt}_decrypted.txt");
            File.WriteAllBytes(decryptedPath, decryptedBytes);

            Console.WriteLine($"Файл успішно розшифровано -> {decryptedPath}");
            Console.WriteLine($"Вміст розшифрованого файлу:\n---\n{Encoding.UTF8.GetString(decryptedBytes)}\n---");
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            // Автоматично створюємо тестовий файл, якщо його ще немає
            string sampleFile = Path.Combine("P4.1. VernamCipher", "sample.txt");
            if (!Directory.Exists("P4.1. VernamCipher"))
                sampleFile = "sample.txt";

            if (!File.Exists(sampleFile))
            {
                File.WriteAllText(sampleFile, "Секретне повідомлення студента групи Mit21 для лабораторної №4 (Шифр Вернама).", Encoding.UTF8);
            }

            string sampleDat = Path.ChangeExtension(sampleFile, ".dat");

            while (true)
            {
                Console.WriteLine("\n=== Лабораторна №4: Шифр Вернама (XOR) ===");
                Console.WriteLine("1. Зашифрувати файл (запис у *.dat)");
                Console.WriteLine("2. Розшифрувати файл (*.dat)");
                Console.WriteLine("0. Вихід");
                Console.Write("Оберіть дію: ");

                string choice = (Console.ReadLine() ?? "").Trim();
                Console.WriteLine();

                if (choice == "1")
                    EncryptFile(sampleFile);
                else if (choice == "2")
                    DecryptFile(sampleDat);
                else if (choice == "0")
                    break;
                else
                    Console.WriteLine("Невірний вибір. Спробуйте ще раз.");
            }
        }
    }
}
