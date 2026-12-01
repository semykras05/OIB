using System;
using System.Security;
using System.Text;
using System.Threading;

namespace AuthAndRolesApp
{
    internal class Program
    {
        // Захищений метод №1: доступний лише ролі "Admins"
        static void AdminSecretFeature()
        {
            Protector.DemandRole("Admins");
            Console.WriteLine("    [OK] AdminSecretFeature(): доступ НАДАНО -> відкрито панель керування безпекою.");
        }

        // Захищений метод №2: доступний ролі "Managers"
        static void ManagerReportFeature()
        {
            Protector.DemandRole("Managers");
            Console.WriteLine("    [OK] ManagerReportFeature(): доступ НАДАНО -> сформовано фінансовий звіт.");
        }

        // Захищений метод №3: доступний ролі "Users"
        static void UserProfileFeature()
        {
            Protector.DemandRole("Users");
            Console.WriteLine("    [OK] UserProfileFeature(): доступ НАДАНО -> відкрито профіль користувача.");
        }

        static void TryCallFeature(Action feature, string featureName)
        {
            try
            {
                feature();
            }
            catch (SecurityException ex)
            {
                Console.WriteLine($"    [ВІДМОВА] {featureName}: {ex.Message}");
            }
        }

        static void TestUserSession(string login, string password)
        {
            Console.WriteLine($"--- Спроба входу: логін = \"{login}\", пароль = \"{password}\" ---");
            bool loggedIn = Protector.LogIn(login, password);

            if (!loggedIn)
            {
                Console.WriteLine("  Автентифікація: НЕВДАЛА (невірний логін або пароль).");
                TryCallFeature(AdminSecretFeature, "AdminSecretFeature()");
                Console.WriteLine();
                return;
            }

            var identity = Thread.CurrentPrincipal!.Identity!;
            Console.WriteLine($"  Автентифікація: УСПІШНА | Name = {identity.Name} | Type = {identity.AuthenticationType} | IsAuthenticated = {identity.IsAuthenticated}");

            TryCallFeature(AdminSecretFeature, "AdminSecretFeature()");
            TryCallFeature(ManagerReportFeature, "ManagerReportFeature()");
            TryCallFeature(UserProfileFeature, "UserProfileFeature()");

            Protector.LogOut();
            Console.WriteLine();
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            Console.WriteLine("=== Лабораторна №8: Автентифікація та авторизація на основі ролей ===\n");

            // 1. Реєстрація 4 користувачів із різною приналежністю до ролей
            var usersToRegister = new (string Login, string Password, string[] Roles)[]
            {
                ("yevhen_admin", "AdminPass2026!",   new[] { "Admins", "Managers", "Users" }),
                ("olha_manager", "ManagerPass2026!", new[] { "Managers", "Users" }),
                ("ivan_user",    "UserPass2026!",    new[] { "Users" }),
                ("guest_user",   "GuestPass2026!",   new[] { "Guests" })
            };

            Console.WriteLine("Зареєстровано 4 користувачів (PBKDF2-SHA256, 160000 ітерацій):");
            foreach (var u in usersToRegister)
            {
                User created = Protector.Register(u.Login, u.Password, u.Roles);
                Console.WriteLine($"  • {created.Login,-13} | Ролі: [{string.Join(", ", created.Roles)}]");
            }
            Console.WriteLine();

            // 2. Тест невдалої автентифікації (невірний пароль)
            TestUserSession("yevhen_admin", "WrongPassword");

            // 3. Тест автентифікації та авторизації для всіх 4 користувачів
            foreach (var u in usersToRegister)
            {
                TestUserSession(u.Login, u.Password);
            }

            Console.WriteLine("Натисніть Enter для виходу...");
            Console.ReadLine();
        }
    }
}
