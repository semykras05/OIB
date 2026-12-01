using System;
using System.Linq;
using System.Text;

namespace SaltedHashApp
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Хешування паролів із додаванням \"солі\" (SaltedHash) ===\n");

            string password = "MySuperPassword2026!";
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

            // Генеруємо дві різні випадкові солі (по 32 байти) для одного й того ж пароля
            byte[] salt1 = SaltedHash.GenerateSalt(32);
            byte[] salt2 = SaltedHash.GenerateSalt(32);

            byte[] hash1 = SaltedHash.HashPasswordWithSalt(passwordBytes, salt1);
            byte[] hash2 = SaltedHash.HashPasswordWithSalt(passwordBytes, salt2);

            Console.WriteLine($"Вхідний пароль: {password}\n");

            Console.WriteLine("Користувач 1 (сіль #1):");
            Console.WriteLine($"  Сіль 1: {Convert.ToBase64String(salt1)}");
            Console.WriteLine($"  Хеш  1: {Convert.ToBase64String(hash1)}\n");

            Console.WriteLine("Користувач 2 (той самий пароль, але сіль #2):");
            Console.WriteLine($"  Сіль 2: {Convert.ToBase64String(salt2)}");
            Console.WriteLine($"  Хеш  2: {Convert.ToBase64String(hash2)}\n");

            // Перевірка, що хеші різні для різних солей
            Console.WriteLine($"Хеш 1 == Хеш 2 (різні солі): {hash1.SequenceEqual(hash2)}");

            // Перевірка правильного пароля з його рідною сіллю (сіль #1)
            byte[] verifyHash = SaltedHash.HashPasswordWithSalt(Encoding.UTF8.GetBytes(password), salt1);
            Console.WriteLine($"Перевірка правильного пароля (з сіллю #1): {hash1.SequenceEqual(verifyHash)}");

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
