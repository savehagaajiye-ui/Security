using System.Security.Cryptography;

namespace SafeVault.Security;

/// <summary>
/// Secure password hashing with BCrypt (salted, adaptive work factor).
/// </summary>
public static class PasswordHasher
{
    // Work factor 12 balances security and performance for demo/local use
    private const int WorkFactor = 12;

    public static string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    public static bool VerifyPassword(string password, string passwordHash)
    {
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(passwordHash))
        {
            return false;
        }

        try
        {
            return BCrypt.Net.BCrypt.Verify(password, passwordHash);
        }
        catch (BCrypt.Net.SaltParseException)
        {
            return false;
        }
    }

    /// <summary>
    /// Creates a high-entropy password that is never disclosed; used when a legacy
    /// create path does not supply a password (account cannot be logged into).
    /// </summary>
    public static string CreateUnusablePasswordHash()
    {
        var random = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        return HashPassword(random);
    }
}
