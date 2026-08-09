using SafeVault.Security;

namespace SafeVault.Auth;

/// <summary>
/// Role-based access control (RBAC) for SafeVault features and routes.
/// </summary>
public static class AuthorizationService
{
    public const string AdminDashboard = "AdminDashboard";
    public const string UserProfile = "UserProfile";
    public const string VaultRecords = "VaultRecords";

    /// <summary>
    /// Returns true when the principal holds the required role.
    /// </summary>
    public static bool IsInRole(UserPrincipal? principal, UserRole role)
    {
        return principal is not null && principal.Role == role;
    }

    /// <summary>
    /// Returns true when the principal is an administrator.
    /// </summary>
    public static bool IsAdmin(UserPrincipal? principal) => IsInRole(principal, UserRole.Admin);

    /// <summary>
    /// Protects the Admin Dashboard so only admins can access it.
    /// </summary>
    public static bool CanAccessAdminDashboard(UserPrincipal? principal) => IsAdmin(principal);

    /// <summary>
    /// Authorizes access to a named resource based on role policies.
    /// </summary>
    public static AuthorizationResult Authorize(UserPrincipal? principal, string resource)
    {
        if (principal is null)
        {
            return AuthorizationResult.Denied("Authentication required.");
        }

        return resource switch
        {
            AdminDashboard when IsAdmin(principal) =>
                AuthorizationResult.Granted($"Access granted to {resource}."),

            AdminDashboard =>
                AuthorizationResult.Denied("Admin role required to access the Admin Dashboard."),

            UserProfile or VaultRecords =>
                AuthorizationResult.Granted($"Access granted to {resource}."),

            _ => AuthorizationResult.Denied("Unknown resource.")
        };
    }
}

public sealed class AuthorizationResult
{
    public bool IsAllowed { get; init; }
    public string Message { get; init; } = string.Empty;

    public static AuthorizationResult Granted(string message) =>
        new() { IsAllowed = true, Message = message };

    public static AuthorizationResult Denied(string message) =>
        new() { IsAllowed = false, Message = message };
}
