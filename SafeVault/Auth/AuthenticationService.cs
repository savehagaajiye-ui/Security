using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Auth;

/// <summary>
/// Authenticates users by verifying usernames against stored BCrypt password hashes.
/// </summary>
public class AuthenticationService
{
    // Precomputed dummy hash so unknown-user logins still run a BCrypt verify
    private static readonly string DummyPasswordHash =
        PasswordHasher.HashPassword("SafeVault-timing-dummy-not-a-real-password");

    private readonly UserRepository _repository;

    public AuthenticationService(UserRepository repository)
    {
        _repository = repository;
    }

    /// <summary>
    /// Public self-registration. Always assigns the User role (Activity 3 fix:
    /// callers previously could pass Admin and escalate privileges).
    /// </summary>
    public RegistrationResult Register(string? username, string? email, string? password) =>
        CreateAccount(username, email, password, UserRole.User);

    /// <summary>
    /// Provisions an account with an elevated role. Allowed only when:
    /// - the actor is an authenticated Admin, or
    /// - the database has no users yet (bootstrap first admin).
    /// </summary>
    public RegistrationResult ProvisionUser(
        string? username,
        string? email,
        string? password,
        UserRole role,
        UserPrincipal? actor)
    {
        var isBootstrap = _repository.GetUserCount() == 0 && role == UserRole.Admin;
        var isAdminActor = AuthorizationService.IsAdmin(actor);

        if (!isBootstrap && !isAdminActor)
        {
            return RegistrationResult.Failed("Only administrators can provision privileged accounts.");
        }

        return CreateAccount(username, email, password, role);
    }

    private RegistrationResult CreateAccount(
        string? username,
        string? email,
        string? password,
        UserRole role)
    {
        if (!InputValidator.TryValidateUserInput(username, email, out var safeUsername, out var safeEmail))
        {
            return RegistrationResult.Failed("Invalid or potentially malicious input.");
        }

        if (!InputValidator.IsValidPassword(password))
        {
            return RegistrationResult.Failed("Password does not meet security requirements.");
        }

        if (!_repository.CreateUser(safeUsername, safeEmail, password!, role))
        {
            return RegistrationResult.Failed("Unable to create user.");
        }

        return RegistrationResult.Succeeded(safeUsername, role);
    }

    /// <summary>
    /// Verifies credentials. Failure messages are generic to avoid username enumeration.
    /// </summary>
    public LoginResult Login(string? username, string? password)
    {
        const string invalidCredentials = "Invalid username or password.";

        if (!InputValidator.IsValidUsername(username) || string.IsNullOrEmpty(password))
        {
            return LoginResult.Failed(invalidCredentials);
        }

        var account = _repository.GetUserCredentials(username!);
        if (account is null)
        {
            // Dummy verify reduces timing differences between unknown vs wrong password
            _ = PasswordHasher.VerifyPassword(password, DummyPasswordHash);
            return LoginResult.Failed(invalidCredentials);
        }

        if (!PasswordHasher.VerifyPassword(password, account.PasswordHash))
        {
            return LoginResult.Failed(invalidCredentials);
        }

        var principal = new UserPrincipal(account.UserId, account.Username, account.Email, account.Role);
        return LoginResult.Succeeded(principal);
    }
}

public sealed class UserPrincipal
{
    public UserPrincipal(int userId, string username, string email, UserRole role)
    {
        UserId = userId;
        Username = username;
        Email = email;
        Role = role;
    }

    public int UserId { get; }
    public string Username { get; }
    public string Email { get; }
    public UserRole Role { get; }
}

public sealed class LoginResult
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public UserPrincipal? Principal { get; init; }

    public static LoginResult Succeeded(UserPrincipal principal) =>
        new() { Success = true, Message = "Login successful.", Principal = principal };

    public static LoginResult Failed(string message) =>
        new() { Success = false, Message = message };
}

public sealed class RegistrationResult
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public string? Username { get; init; }
    public UserRole Role { get; init; }

    public static RegistrationResult Succeeded(string username, UserRole role) =>
        new()
        {
            Success = true,
            Message = "Registration successful.",
            Username = username,
            Role = role
        };

    public static RegistrationResult Failed(string message) =>
        new() { Success = false, Message = message };
}
