using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace RsaContainerApp
{
    internal class Program
    {
        static string CleanPath(string input) => input.Trim().Trim('\'', '"');

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            const string containerName = "Semykras_RSA2048_Container";
            var container = new RsaKeyContainer(containerName);

            string projectDir = Directory.Exists("P6.2. RsaContainerAndXml")
                ? "P6.2. RsaContainerAndXml"
                : Directory.GetCurrentDirectory();

            string myPublicKeyPath = Path.Combine(projectDir, "Semykras.xml");

            while (true)
            {
                Console.WriteLine("\n=== Лабораторна №6: RSA (Контейнер ключів + XML + Обмін вітаннями) ===");
                Console.WriteLine($"Контейнер: {containerName} ({(container.ContainerExists ? "ІСНУЄ" : "не створено")})");
                Console.WriteLine("1. Згенерувати нову пару ключів RSA-2048 у контейнері та зберегти відкритий ключ у Semykras.xml");
                Console.WriteLine("2. Тест: зашифрувати (через Semykras.xml) і розшифрувати (з контейнера) власним ключем");
                Console.WriteLine("3. Зашифрувати вітання для іншого студента за його файлом *.xml");
                Console.WriteLine("4. Розшифрувати отримане вітання своїм закритим ключем із контейнера");
                Console.WriteLine("5. Видалити контейнер ключів");
                Console.WriteLine("0. Вихід");
                Console.Write("Оберіть дію: ");

                string choice = (Console.ReadLine() ?? "").Trim();
                Console.WriteLine();

                try
                {
                    if (choice == "1")
                    {
                        container.AssignNewKey(2048);
                        container.ExportPublicKeyToXml(myPublicKeyPath);

                        Console.WriteLine($"Пару ключів RSA-2048 збережено у локальному контейнері:\n  {container.ContainerPath}");
                        Console.WriteLine($"\nВІДКРИТИЙ ключ (без приватних параметрів) збережено у файл:\n  {Path.GetFullPath(myPublicKeyPath)}");
                        Console.WriteLine("\nСаме файл Semykras.xml можна безпечно надсилати у робочий чат!");
                    }
                    else if (choice == "2")
                    {
                        if (!File.Exists(myPublicKeyPath))
                            container.ExportPublicKeyToXml(myPublicKeyPath);

                        const string testMsg = "Перевірка роботи контейнера ключів RSA-2048 та XML-ключа (Семикрас, МІТ-21).";
                        byte[] encrypted = RsaKeyContainer.EncryptWithPublicKeyXml(
                            myPublicKeyPath, Encoding.UTF8.GetBytes(testMsg), RSAEncryptionPadding.OaepSHA1);

                        var (decrypted, paddingUsed) = container.DecryptFromContainer(encrypted);
                        string restored = Encoding.UTF8.GetString(decrypted);

                        Console.WriteLine($"Оригінал:             {testMsg}");
                        Console.WriteLine($"Зашифровано (Base64): {Convert.ToBase64String(encrypted)}");
                        Console.WriteLine($"Розшифровано ({paddingUsed}): {restored}");
                        Console.WriteLine($"Збіг із оригіналом:   {testMsg == restored}");
                    }
                    else if (choice == "3")
                    {
                        Console.Write("Введіть шлях до *.xml файлу відкритого ключа студента (можна перетягнути файл у термінал): ");
                        string xmlPath = CleanPath(Console.ReadLine() ?? "");
                        if (!File.Exists(xmlPath))
                        {
                            Console.WriteLine($"Помилка: файл \"{xmlPath}\" не знайдено.");
                            continue;
                        }

                        Console.Write("Введіть текст вітання (до ~190 байт): ");
                        string greeting = Console.ReadLine() ?? "";

                        Console.Write("Режим доповнення (1 = OAEP-SHA1 [стандарт Windows/.NET], 2 = OAEP-SHA256, Enter = 1): ");
                        string padChoice = (Console.ReadLine() ?? "1").Trim();
                        var padding = padChoice == "2" ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1;

                        byte[] encrypted = RsaKeyContainer.EncryptWithPublicKeyXml(
                            xmlPath, Encoding.UTF8.GetBytes(greeting), padding);

                        string base64Cipher = Convert.ToBase64String(encrypted);
                        string recipientName = Path.GetFileNameWithoutExtension(xmlPath);
                        string outBinPath = Path.Combine(projectDir, $"greeting_for_{recipientName}.dat");
                        string outTxtPath = Path.Combine(projectDir, $"greeting_for_{recipientName}_base64.txt");

                        File.WriteAllBytes(outBinPath, encrypted);
                        File.WriteAllText(outTxtPath, base64Cipher, Encoding.UTF8);

                        Console.WriteLine($"\nВітання для {recipientName} успішно зашифровано!");
                        Console.WriteLine($"Base64 (скопіюйте й надішліть студенту в чат):\n{base64Cipher}\n");
                        Console.WriteLine($"Також збережено файли:\n  Бінарний: {outBinPath}\n  Base64:   {outTxtPath}");
                    }
                    else if (choice == "4")
                    {
                        Console.Write("Вставте зашифрований текст (Base64) АБО шлях до файлу (*.dat / *.bin / *.txt): ");
                        string input = CleanPath(Console.ReadLine() ?? "");

                        byte[] cipherBytes;
                        if (File.Exists(input))
                        {
                            byte[] raw = File.ReadAllBytes(input);
                            // Перевіряємо, чи це текстовий файл із Base64, чи чисті бінарні байти
                            string maybeText = Encoding.UTF8.GetString(raw).Trim();
                            if (raw.Length != 256 && TryFromBase64(maybeText, out byte[] decodedFromFile))
                                cipherBytes = decodedFromFile;
                            else
                                cipherBytes = raw;
                        }
                        else
                        {
                            cipherBytes = Convert.FromBase64String(input);
                        }

                        var (plainBytes, paddingUsed) = container.DecryptFromContainer(cipherBytes);
                        string decryptedText = Encoding.UTF8.GetString(plainBytes);

                        Console.WriteLine($"\nУСПІШНО РОЗШИФРОВАНО (режим: {paddingUsed}):");
                        Console.WriteLine("--------------------------------------------------");
                        Console.WriteLine(decryptedText);
                        Console.WriteLine("--------------------------------------------------");
                    }
                    else if (choice == "5")
                    {
                        container.DeleteContainer();
                        Console.WriteLine("Контейнер ключів успішно видалено.");
                    }
                    else if (choice == "0")
                    {
                        break;
                    }
                    else
                    {
                        Console.WriteLine("Невірний вибір.");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Помилка: {ex.Message}");
                }
            }
        }

        static bool TryFromBase64(string text, out byte[] bytes)
        {
            try
            {
                bytes = Convert.FromBase64String(text);
                return true;
            }
            catch
            {
                bytes = Array.Empty<byte>();
                return false;
            }
        }
    }
}
