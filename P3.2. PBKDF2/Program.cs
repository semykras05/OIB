using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Pbkdf2App
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Дослідження часу роботи алгоритму PBKDF2 ===\n");
            Console.Write("Введіть номер вашого варіанта (номер у списку групи): ");
            int variant = int.Parse(Console.ReadLine() ?? "1");

            int startIterations = variant * 10_000;
            int step = 50_000;
            int pointsCount = 10;
            int repeats = 3; // середнє за 3 запуски для точності (як у методичці)

            byte[] passwordBytes = Encoding.UTF8.GetBytes("MySuperPassword2026!");
            byte[] salt = PBKDF2.GenerateSalt(32);

            HashAlgorithmName[] algorithms =
            {
                HashAlgorithmName.MD5,
                HashAlgorithmName.SHA1,
                HashAlgorithmName.SHA256,
                HashAlgorithmName.SHA384,
                HashAlgorithmName.SHA512
            };

            Console.WriteLine($"\nВаріант: {variant} | Старт: {startIterations} ітерацій | Крок: {step} | Точок: {pointsCount}");
            Console.WriteLine($"Сіль (Base64): {Convert.ToBase64String(salt)}\n");

            // Прогрів для точності вимірювань
            new PBKDF2(HashAlgorithmName.SHA256).HashPassword(passwordBytes, salt, 1000);

            // Заголовок таблиці
            Console.WriteLine($"{"Ітерації",10} | {"MD5 (мс)",10} | {"SHA1 (мс)",10} | {"SHA256 (мс)",11} | {"SHA384 (мс)",11} | {"SHA512 (мс)",11}");
            Console.WriteLine(new string('-', 76));

            for (int i = 0; i < pointsCount; i++)
            {
                int iterations = startIterations + i * step;
                double[] avgTimes = new double[algorithms.Length];

                for (int a = 0; a < algorithms.Length; a++)
                {
                    var pbkdf2 = new PBKDF2(algorithms[a]);
                    long totalMs = 0;

                    for (int r = 0; r < repeats; r++)
                    {
                        Stopwatch sw = Stopwatch.StartNew();
                        pbkdf2.HashPassword(passwordBytes, salt, iterations);
                        sw.Stop();
                        totalMs += sw.ElapsedMilliseconds;
                    }

                    avgTimes[a] = (double)totalMs / repeats;
                }

                Console.WriteLine($"{iterations,10} | {avgTimes[0],10:F1} | {avgTimes[1],10:F1} | {avgTimes[2],11:F1} | {avgTimes[3],11:F1} | {avgTimes[4],11:F1}");
            }

            Console.WriteLine("\nПриклад згенерованого хешу PBKDF2 (SHA256):");
            var demoHash = new PBKDF2(HashAlgorithmName.SHA256).HashPassword(passwordBytes, salt, startIterations);
            Console.WriteLine(Convert.ToBase64String(demoHash));

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
