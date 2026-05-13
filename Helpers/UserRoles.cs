namespace JwtRoleAuthApi.Helpers;

public static class UserRoles
{
    public const string Admin = "Admin";
    public const string Manager = "Manager";
    public const string User = "User";

    public static readonly string[] All = [Admin, Manager, User];

    public static bool TryNormalize(string? role, out string normalizedRole)
    {
        normalizedRole = All.FirstOrDefault(
            validRole => string.Equals(validRole, role?.Trim(), StringComparison.OrdinalIgnoreCase))
            ?? string.Empty;

        return normalizedRole.Length > 0;
    }
}
