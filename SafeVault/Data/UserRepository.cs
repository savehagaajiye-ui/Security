using Microsoft.Data.Sqlite;
using SafeVault.Security;

namespace SafeVault.Data;

/// <summary>
/// Secure data access using parameterized queries to prevent SQL injection.
/// Uses SQLite for local/demo use; the same parameter style applies to MySQL/SQL Server.
/// </summary>
public class UserRepository : IDisposable
{
    private readonly SqliteConnection _connection;

    public UserRepository(string connectionString = "Data Source=:memory:")
    {
        _connection = new SqliteConnection(connectionString);
        _connection.Open();
        EnsureSchema();
    }

    private void EnsureSchema()
    {
        using var command = _connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Users (
                UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL UNIQUE,
                Email TEXT NOT NULL UNIQUE,
                PasswordHash TEXT NOT NULL,
                Role TEXT NOT NULL DEFAULT 'User'
            );
            """;
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// Activity 1 compatibility: creates a user without a known password (cannot log in).
    /// </summary>
    public bool CreateUser(string username, string email) =>
        CreateUser(username, email, password: null, UserRole.User);

    /// <summary>
    /// Inserts a user with a BCrypt password hash and role using parameterized values.
    /// </summary>
    public bool CreateUser(string username, string email, string? password, UserRole role = UserRole.User)
    {
        if (!InputValidator.TryValidateUserInput(username, email, out var safeUsername, out var safeEmail))
        {
            return false;
        }

        string passwordHash;
        if (password is null)
        {
            passwordHash = PasswordHasher.CreateUnusablePasswordHash();
        }
        else
        {
            if (!InputValidator.IsValidPassword(password))
            {
                return false;
            }

            passwordHash = PasswordHasher.HashPassword(password);
        }

        using var command = _connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Users (Username, Email, PasswordHash, Role)
            VALUES ($username, $email, $passwordHash, $role);
            """;
        command.Parameters.AddWithValue("$username", safeUsername);
        command.Parameters.AddWithValue("$email", safeEmail);
        command.Parameters.AddWithValue("$passwordHash", passwordHash);
        command.Parameters.AddWithValue("$role", role.ToString());

        try
        {
            return command.ExecuteNonQuery() == 1;
        }
        catch (SqliteException)
        {
            // Unique constraint or other DB error — do not leak details to callers
            return false;
        }
    }

    /// <summary>
    /// Retrieves a user by username using a parameterized query.
    /// </summary>
    public UserRecord? GetUserByUsername(string username)
    {
        if (!InputValidator.IsValidUsername(username))
        {
            return null;
        }

        using var command = _connection.CreateCommand();
        command.CommandText = """
            SELECT UserID, Username, Email, Role
            FROM Users
            WHERE Username = $username
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$username", username.Trim());

        using var reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new UserRecord(
            reader.GetInt32(0),
            reader.GetString(1),
            reader.GetString(2),
            ParseRole(reader.GetString(3)));
    }

    /// <summary>
    /// Loads credentials for authentication (includes password hash).
    /// </summary>
    public UserCredentials? GetUserCredentials(string username)
    {
        if (!InputValidator.IsValidUsername(username))
        {
            return null;
        }

        using var command = _connection.CreateCommand();
        command.CommandText = """
            SELECT UserID, Username, Email, Role, PasswordHash
            FROM Users
            WHERE Username = $username
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$username", username.Trim());

        using var reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new UserCredentials(
            reader.GetInt32(0),
            reader.GetString(1),
            reader.GetString(2),
            ParseRole(reader.GetString(3)),
            reader.GetString(4));
    }

    /// <summary>
    /// Searches users by email using a parameterized query (safe for user-provided search terms).
    /// </summary>
    public IReadOnlyList<UserRecord> FindUsersByEmail(string email)
    {
        if (!InputValidator.IsValidEmail(email))
        {
            return Array.Empty<UserRecord>();
        }

        using var command = _connection.CreateCommand();
        command.CommandText = """
            SELECT UserID, Username, Email, Role
            FROM Users
            WHERE Email = $email;
            """;
        command.Parameters.AddWithValue("$email", email.Trim());

        var results = new List<UserRecord>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new UserRecord(
                reader.GetInt32(0),
                reader.GetString(1),
                reader.GetString(2),
                ParseRole(reader.GetString(3))));
        }

        return results;
    }

    /// <summary>
    /// Returns the number of users (for test assertions).
    /// </summary>
    public int GetUserCount()
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Users;";
        return Convert.ToInt32(command.ExecuteScalar());
    }

    /// <summary>
    /// Exposes the open connection for composing secure, parameterized queries
    /// in companion services (e.g. UserSearchService) without string concatenation.
    /// </summary>
    internal SqliteConnection GetConnection() => _connection;

    private static UserRole ParseRole(string role) =>
        Enum.TryParse<UserRole>(role, ignoreCase: true, out var parsed)
            ? parsed
            : UserRole.User;

    public void Dispose()
    {
        _connection.Dispose();
        GC.SuppressFinalize(this);
    }
}

public sealed record UserRecord(int UserId, string Username, string Email, UserRole Role);

public sealed record UserCredentials(
    int UserId,
    string Username,
    string Email,
    UserRole Role,
    string PasswordHash);
