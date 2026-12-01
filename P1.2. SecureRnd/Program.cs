using System;

namespace SecureRnd
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;

            Console.WriteLine("=== Генерація криптографічно стійких випадкових чисел ===\n");

            for (int i = 1; i <= 5; i++)
            {
                byte[] randomBytes = SecureRandomGenerator.GenerateRndBytes(32);
                string randomNumber = Convert.ToBase64String(randomBytes);

                Console.WriteLine($"Спроба {i}: {randomNumber}");
            }

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
