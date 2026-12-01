using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace AuthAndRolesApp
{
    public static class Protector
    {
        private const int Iterations = 160_000; // Варіант 16 * 10 000
        private static readonly Dictionary<string, User> Users = new();

        // Генерація криптостійкої солі
        private static byte[] GenerateSalt(int length = 16)
        {
            byte[] salt = new byte[length];
            RandomNumberGenerator.Fill(salt);
            return salt;
        }

        // Обчислення хешу пароля із сіллю за алгоритмом PBKDF2 (SHA-256)
        private static byte[] HashPassword(string password, byte[] salt)
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                32);
        }

        // Реєстрація нового користувача з його ролями
        public static User Register(string username, string password, string[] roles)
        {
            if (Users.ContainsKey(username))
                throw new ArgumentException($"Користувач '{username}' уже зареєстрований.");

            byte[] saltBytes = GenerateSalt();
            byte[] hashBytes = HashPassword(password, saltBytes);

            var user = new User
            {
                Login = username,
                Salt = Convert.ToBase64String(saltBytes),
                SaltedHashedPassword = Convert.ToBase64String(hashBytes),
                Roles = roles
            };

            Users.Add(user.Login, user);
            return user;
        }

        // Перевірка правильності введеного пароля
        public static bool CheckPassword(string username, string password)
        {
            if (!Users.TryGetValue(username, out User? user))
                return false;

            byte[] saltBytes = Convert.FromBase64String(user.Salt);
            byte[] storedHash = Convert.FromBase64String(user.SaltedHashedPassword);
            byte[] computedHash = HashPassword(password, saltBytes);

            // Порівняння з постійним часом для захисту від timing-атак
            return CryptographicOperations.FixedTimeEquals(storedHash, computedHash);
        }

        // Автентифікація користувача та збереження його у потоці виконання
        public static bool LogIn(string username, string password)
        {
            if (!CheckPassword(username, password))
            {
                Thread.CurrentPrincipal = null;
                return false;
            }

            User user = Users[username];
            var identity = new GenericIdentity(user.Login, "OIBAuth");
            var principal = new GenericPrincipal(identity, user.Roles);

            Thread.CurrentPrincipal = principal;
            return true;
        }

        public static void LogOut()
        {
            Thread.CurrentPrincipal = null;
        }

        // Перевірка авторизації на основі ролей
        public static void DemandRole(string requiredRole)
        {
            IPrincipal? principal = Thread.CurrentPrincipal;

            if (principal == null || principal.Identity == null || !principal.Identity.IsAuthenticated)
                throw new SecurityException("Користувач не автентифікований.");

            if (!principal.IsInRole(requiredRole))
                throw new SecurityException(
                    $"Користувач '{principal.Identity.Name}' не має ролі '{requiredRole}'.");
        }
    }
}
