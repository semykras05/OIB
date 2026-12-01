using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace CrackMd5
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            // MD5 хеш-код пароля у вигляді GUID із завдання
            Guid targetGuid = new Guid("db93c299-351e-79f3-0bfc-a6424576a5a8");

            Console.WriteLine("=== Відновлення 8-цифрового пароля за MD5 хеш-кодом ===\n");
            Console.WriteLine($"Цільовий MD5 (GUID): {targetGuid}");
            Console.WriteLine("Виконується перебір паролів (00000000 - 99999999)...\n");

            Stopwatch sw = Stopwatch.StartNew();
            string foundPassword = "";

            // Паралельний перебір на всіх ядрах процесора (займає кілька секунд)
            Parallel.For(0, 100_000_000, (i, state) =>
            {
                string candidate = i.ToString("D8"); // формує 8 цифр, напр. 00042159
                byte[] bytes = Encoding.UTF8.GetBytes(candidate);
                byte[] hash = MD5.HashData(bytes);

                if (new Guid(hash) == targetGuid)
                {
                    foundPassword = candidate;
                    state.Stop(); // зупиняємо пошук, щойно знайшли пароль
                }
            });

            sw.Stop();

            if (foundPassword != "")
            {
                Console.WriteLine($"Пароль успішно відновлено: {foundPassword}");
                Console.WriteLine($"Час підбору: {sw.Elapsed.TotalSeconds:F2} сек.");
            }
            else
            {
                Console.WriteLine("Пароль не знайдено.");
            }

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
