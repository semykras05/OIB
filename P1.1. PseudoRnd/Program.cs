using System;

namespace PseudoRnd
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;

            Console.WriteLine("=== Генерація псевдовипадкових чисел (System.Random) ===\n");

            // 1. Два генератори з ОДНАКОВИМ початковим значенням (seed = 1234)
            Random random1 = new Random(1234);
            Random random2 = new Random(1234);

            Console.WriteLine("Послідовність 1 (seed = 1234):");
            for (int i = 0; i < 10; i++)
            {
                Console.Write(random1.Next(1, 101) + " ");
            }
            Console.WriteLine("\n");

            Console.WriteLine("Послідовність 2 (seed = 1234):");
            for (int i = 0; i < 10; i++)
            {
                Console.Write(random2.Next(1, 101) + " ");
            }
            Console.WriteLine("\n");

            // 2. Генератор з ІНШИМ початковим значенням (seed = 5678)
            Random random3 = new Random(5678);

            Console.WriteLine("Послідовність 3 (seed = 5678):");
            for (int i = 0; i < 10; i++)
            {
                Console.Write(random3.Next(1, 101) + " ");
            }
            Console.WriteLine("\n");

            // 3. Генератор без заданого seed
            Random random4 = new Random();

            Console.WriteLine("Послідовність 4 (без заданого seed):");
            for (int i = 0; i < 10; i++)
            {
                Console.Write(random4.Next(1, 101) + " ");
            }
            Console.WriteLine("\n");

            Console.WriteLine("Натисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
