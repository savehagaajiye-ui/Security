using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Security;

/// <summary>
/// Validates and sanitizes user input to mitigate XSS and injection attacks.
/// </summary>
public static class InputValidator
{
    private static readonly Regex UsernamePattern =
        new(@"^[A-Za-z0-9_\-]{3,100}$", RegexOptions.Compiled);

    private static readonly Regex EmailPattern =
        new(@"^[^@\s<>""']+@[^@\s<>""']+\.[^@\s<>""']+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Characters and patterns commonly used in XSS / SQL injection payloads
    private static readonly string[] DangerousTokens =
    [
        "<script", "</script", "javascript:", "onerror=", "onload=",
        "onclick=", "onmouseover=", "<iframe", "<img", "<svg",
        "';", "drop ", "delete ", "insert ", "update ", "exec ",
        "xp_", "--", "/*", "*/", "@@", "char(", "nchar(", "varchar(",
        "alter ", "create ", "shutdown", "0x"
    ];

    /// <summary>
    /// Sanitizes raw input by trimming, removing null bytes, and HTML-encoding
    /// remaining content so it cannot execute as script when rendered.
    /// </summary>
    public static string SanitizeInput(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        var cleaned = input
            .Replace("\0", string.Empty)
            .Trim();

        // Encode HTML special characters to neutralize XSS payloads
        return WebUtility.HtmlEncode(cleaned);
    }

    /// <summary>
    /// Returns true when the input contains known malicious patterns.
    /// </summary>
    public static bool ContainsMaliciousContent(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        var lower = input.ToLowerInvariant();
        return DangerousTokens.Any(token => lower.Contains(token, StringComparison.Ordinal));
    }

    /// <summary>
    /// Validates a username: length, allowed characters, and no malicious content.
    /// </summary>
    public static bool IsValidUsername(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        if (ContainsMaliciousContent(username))
        {
            return false;
        }

        return UsernamePattern.IsMatch(username.Trim());
    }

    /// <summary>
    /// Validates an email address format and rejects malicious content.
    /// </summary>
    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return false;
        }

        if (ContainsMaliciousContent(email))
        {
            return false;
        }

        var trimmed = email.Trim();
        if (trimmed.Length > 100)
        {
            return false;
        }

        return EmailPattern.IsMatch(trimmed);
    }

    /// <summary>
    /// Validates a password: length bounds and no null bytes. Complexity is enforced
    /// at registration; stored secrets are always hashed (never plaintext).
    /// </summary>
    public static bool IsValidPassword(string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return false;
        }

        if (password.Contains('\0'))
        {
            return false;
        }

        // 8–128 chars: resists trivial passwords while allowing passphrases
        return password.Length is >= 8 and <= 128;
    }

    /// <summary>
    /// Validates both username and email for a form submission.
    /// </summary>
    public static bool TryValidateUserInput(string? username, string? email, out string sanitizedUsername, out string sanitizedEmail)
    {
        sanitizedUsername = string.Empty;
        sanitizedEmail = string.Empty;

        if (!IsValidUsername(username) || !IsValidEmail(email))
        {
            return false;
        }

        // Store canonical (trimmed) values; HTML encode only when rendering to HTML
        sanitizedUsername = username!.Trim();
        sanitizedEmail = email!.Trim();
        return true;
    }
}
