using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault;

/// <summary>
/// Example form submission handler that validates input before persisting.
/// </summary>
public class FormSubmissionService
{
    private readonly UserRepository _repository;

    public FormSubmissionService(UserRepository repository)
    {
        _repository = repository;
    }

    public FormSubmissionResult Submit(string? username, string? email)
    {
        if (!InputValidator.TryValidateUserInput(username, email, out var safeUsername, out var safeEmail))
        {
            return FormSubmissionResult.Rejected("Invalid or potentially malicious input.");
        }

        // Values intended for HTML display must be encoded
        var displayUsername = InputValidator.SanitizeInput(safeUsername);
        var displayEmail = InputValidator.SanitizeInput(safeEmail);

        var created = _repository.CreateUser(safeUsername, safeEmail);
        if (!created)
        {
            return FormSubmissionResult.Rejected("Unable to create user.");
        }

        return FormSubmissionResult.Accepted(displayUsername, displayEmail);
    }
}

public sealed class FormSubmissionResult
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public string? DisplayUsername { get; init; }
    public string? DisplayEmail { get; init; }

    public static FormSubmissionResult Accepted(string displayUsername, string displayEmail) =>
        new()
        {
            Success = true,
            Message = "User created successfully.",
            DisplayUsername = displayUsername,
            DisplayEmail = displayEmail
        };

    public static FormSubmissionResult Rejected(string message) =>
        new() { Success = false, Message = message };
}
