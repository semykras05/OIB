using System;
using System.Security.Cryptography;
using System.Text;

namespace Hashing
{
    internal class Program
    {
        // Методи обчислення хеш-кодів для 5 алгоритмів (як у методичці)
        static byte[] ComputeHashMd5(byte[] data)
        {
            using (var md5 = MD5.Create())
            {
                return md5.ComputeHash(data);
            }
        }

        static byte[] ComputeHashSha1(byte[] data)
        {
            using (var sha1 = SHA1.Create())
            {
                return sha1.ComputeHash(data);
            }
        }

        static byte[] ComputeHashSha256(byte[] data)
        {
            using (var sha256 = SHA256.Create())
            {
                return sha256.ComputeHash(data);
            }
        }

        static byte[] ComputeHashSha384(byte[] data)
        {
            using (var sha384 = SHA384.Create())
            {
                return sha384.ComputeHash(data);
            }
        }

        static byte[] ComputeHashSha512(byte[] data)
        {
            using (var sha512 = SHA512.Create())
            {
                return sha512.ComputeHash(data);
            }
        }

        static void PrintAllHashes(string text)
        {
            byte[] data = Encoding.UTF8.GetBytes(text);

            byte[] md5 = ComputeHashMd5(data);
            byte[] sha1 = ComputeHashSha1(data);
            byte[] sha256 = ComputeHashSha256(data);
            byte[] sha384 = ComputeHashSha384(data);
            byte[] sha512 = ComputeHashSha512(data);

            Console.WriteLine($"Вхідний рядок: \"{text}\"");
            Console.WriteLine($"  MD5    ({md5.Length} байт / {md5.Length * 8} біт): {Convert.ToBase64String(md5)}");
            Console.WriteLine($"  GUID (з MD5):              {new Guid(md5)}");
            Console.WriteLine($"  SHA1   ({sha1.Length} байт / {sha1.Length * 8} біт): {Convert.ToBase64String(sha1)}");
            Console.WriteLine($"  SHA256 ({sha256.Length} байт / {sha256.Length * 8} біт): {Convert.ToBase64String(sha256)}");
            Console.WriteLine($"  SHA384 ({sha384.Length} байт / {sha384.Length * 8} біт): {Convert.ToBase64String(sha384)}");
            Console.WriteLine($"  SHA512 ({sha512.Length} байт / {sha512.Length * 8} біт): {Convert.ToBase64String(sha512)}");
            Console.WriteLine();
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Порівняння хеш-функцій та лавинний ефект ===\n");

            // Два однакових рядки і третій, що відрізняється на одну літеру (W -> w)
            const string str1 = "Hello World!";
            const string str2 = "Hello World!";
            const string str3 = "Hello world!";

            PrintAllHashes(str1);
            PrintAllHashes(str2);
            PrintAllHashes(str3);

            // Перевірка рівності GUID для MD5 (як у методичці)
            Guid guid1 = new Guid(ComputeHashMd5(Encoding.UTF8.GetBytes(str1)));
            Guid guid2 = new Guid(ComputeHashMd5(Encoding.UTF8.GetBytes(str2)));
            Guid guid3 = new Guid(ComputeHashMd5(Encoding.UTF8.GetBytes(str3)));

            Console.WriteLine($"(GUID1 == GUID2) для однакових рядків: {guid1 == guid2}");
            Console.WriteLine($"(GUID1 == GUID3) для різних рядків:    {guid1 == guid3}");

            Console.WriteLine("\nНатисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}

