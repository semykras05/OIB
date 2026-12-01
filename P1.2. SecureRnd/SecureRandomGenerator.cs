using System.Security.Cryptography;

namespace SecureRnd
{
    public class SecureRandomGenerator
    {
        public static byte[] GenerateRndBytes(int length)
        {
            byte[] randomBytes = new byte[length];

            using (var rnd = RandomNumberGenerator.Create())
            {
                rnd.GetBytes(randomBytes);
            }

            return randomBytes;
        }
    }
}
