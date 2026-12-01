namespace AuthAndRolesApp
{
    public class User
    {
        public string Login { get; set; } = string.Empty;
        public string Salt { get; set; } = string.Empty;
        public string SaltedHashedPassword { get; set; } = string.Empty;
        public string[] Roles { get; set; } = [];
    }
}
