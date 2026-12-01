using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace VernamCrackApp
{
    internal class Program
    {
        static byte[] XorTransform(byte[] data, byte[] key)
        {
            byte[] result = new byte[data.Length];
            for (int i = 0; i < data.Length; i++)
            {
                result[i] = (byte)(data[i] ^ key[i % key.Length]);
            }
            return result;
        }

        // Оцінка "читабельності" тексту (частка коректних літер, цифр, розділових знаків та пробілів)
        static double ScoreText(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            int good = 0;
            foreach (char c in text)
            {
                bool isAsciiPrintable = c >= 32 && c <= 126;
                bool isCyrillic = c >= 0x0400 && c <= 0x04FF;
                bool isWhitespace = c == '\r' || c == '\n' || c == '\t';
                bool isExtraPunct = c == '—' || c == '–' || c == '«' || c == '»' || c == '№' || c == '’';

                if (isAsciiPrintable || isCyrillic || isWhitespace || isExtraPunct)
                    good++;
            }
            return (double)good / text.Length;
        }

        static bool IsPrintableKey(string key)
        {
            return key.Length == 5 && key.All(c => (c >= 32 && c <= 126) || (c >= 0x0400 && c <= 0x04FF));
        }

        static List<(string EncodingName, string Key, double Score, int Pos, string Text)> AttackWithEncoding(
            byte[] cipher, string crib, Encoding encoding)
        {
            byte[] cribBytes = encoding.GetBytes(crib);
            int keyByteLen = cribBytes.Length; // 5 байт для UTF-8 або 10 байт для Unicode (UTF-16)
            var foundKeys = new HashSet<string>();
            var results = new List<(string, string, double, int, string)>();

            for (int pos = 0; pos <= cipher.Length - keyByteLen; pos++)
            {
                byte[] candidateKey = new byte[keyByteLen];
                for (int j = 0; j < keyByteLen; j++)
                {
                    candidateKey[(pos + j) % keyByteLen] = (byte)(cipher[pos + j] ^ cribBytes[j]);
                }

                string keyHex = Convert.ToHexString(candidateKey);
                if (!foundKeys.Add(keyHex)) continue;

                string keyStr = encoding.GetString(candidateKey);
                byte[] plainBytes = XorTransform(cipher, candidateKey);
                string plainText = encoding.GetString(plainBytes);

                double score = ScoreText(plainText);
                if (score >= 0.90 && plainText.Contains(crib))
                {
                    results.Add((encoding.WebName, keyStr, score, pos, plainText));
                }
            }

            return results;
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Дешифрування файлу (Шифр Вернама, ключ 5 символів, фраза \"Mit21\") ===\n");

            // Якщо викладач ще не дав файл — створюємо демонстраційний для перевірки роботи алгоритму
            string demoPath = Directory.Exists("P4.2. VernamCrack")
                ? Path.Combine("P4.2. VernamCrack", "demo_encrypted.dat")
                : "demo_encrypted.dat";

            if (!File.Exists(demoPath))
            {
                string demoPlain = "Контрольний текст для студентів групи Mit21. Успішне дешифрування методом відомого відкритого тексту!";
                byte[] demoEncrypted = XorTransform(Encoding.UTF8.GetBytes(demoPlain), Encoding.UTF8.GetBytes("Key42"));
                File.WriteAllBytes(demoPath, demoEncrypted);
            }

            Console.Write($"Введіть шлях до зашифрованого *.dat файлу від викладача\n(або натисніть Enter для демо-файлу {demoPath}): ");
            string input = (Console.ReadLine() ?? "").Trim().Trim('\'', '"');
            string targetPath = string.IsNullOrEmpty(input) ? demoPath : input;

            if (!File.Exists(targetPath))
            {
                Console.WriteLine($"Помилка: файл \"{targetPath}\" не знайдено.");
                return;
            }

            byte[] cipherBytes = File.ReadAllBytes(targetPath);
            const string knownPhrase = "Mit21";

            Console.WriteLine($"\nФайл: {targetPath} ({cipherBytes.Length} байт)");
            Console.WriteLine($"Апріорна інформація: довжина ключа = 5 символів, фраза = \"{knownPhrase}\"");
            Console.WriteLine("Запуск атаки за відомим фрагментом відкритого тексту...\n");

            Stopwatch sw = Stopwatch.StartNew();

            var candidates = new List<(string EncodingName, string Key, double Score, int Pos, string Text)>();
            candidates.AddRange(AttackWithEncoding(cipherBytes, knownPhrase, Encoding.UTF8));
            candidates.AddRange(AttackWithEncoding(cipherBytes, knownPhrase, Encoding.Unicode));

            sw.Stop();

            var ordered = candidates
                .OrderByDescending(c => IsPrintableKey(c.Key))
                .ThenByDescending(c => c.Score)
                .ToList();

            if (ordered.Count == 0)
            {
                Console.WriteLine("Підходящих ключів не знайдено. Перевірте кодування або файл.");
            }
            else
            {
                var best = ordered[0];
                Console.WriteLine($"УСПІШНО ДЕШИФРОВАНО за {sw.Elapsed.TotalMilliseconds:F2} мс!");
                Console.WriteLine($"Кодування:        {best.EncodingName}");
                Console.WriteLine($"Позиція \"Mit21\":  байт #{best.Pos}");
                Console.WriteLine($"Знайдений ключ:   \"{best.Key}\"");
                Console.WriteLine($"Точність тексту:  {best.Score * 100:F1}%\n");
                Console.WriteLine("Дешифрований текст:");
                Console.WriteLine("--------------------------------------------------");
                Console.WriteLine(best.Text);
                Console.WriteLine("--------------------------------------------------");

                string outPath = Path.Combine(
                    Path.GetDirectoryName(targetPath) ?? "",
                    $"{Path.GetFileNameWithoutExtension(targetPath)}_cracked.txt");
                File.WriteAllText(outPath, best.Text, Encoding.UTF8);
                Console.WriteLine($"\nРезультат збережено у файл: {outPath}");
            }

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
