using Microsoft.Data.Sqlite;
using SafeVault.Security;

namespace SafeVault.Data;

/// <summary>
/// User search using parameterized queries only.
///
/// Activity 3 fix: a prior draft concatenated user input into SQL
/// (e.g. "WHERE Username LIKE '%" + term + "%'"), which enabled SQL injection.
/// All dynamic values are now bound as parameters; LIKE wildcards in input are escaped.
/// </summary>
public class UserSearchService
{
    private readonly SqliteConnection _connection;

    public UserSearchService(UserRepository repository)
    {
        _connection = repository.GetConnection();
    }

    /// <summary>
    /// Searches usernames by substring. Returns empty for invalid/malicious terms.
    /// </summary>
    public IReadOnlyList<UserRecord> SearchByUsername(string? searchTerm, int maxResults = 25)
    {
        if (string.IsNullOrWhiteSpace(searchTerm) || maxResults <= 0)
        {
            return Array.Empty<UserRecord>();
        }

        if (InputValidator.ContainsMaliciousContent(searchTerm))
        {
            return Array.Empty<UserRecord>();
        }

        var trimmed = searchTerm.Trim();
        if (trimmed.Length > 100)
        {
            return Array.Empty<UserRecord>();
        }

        // Escape LIKE metacharacters so user input cannot widen the match pattern
        var escaped = EscapeLikePattern(trimmed);

        using var command = _connection.CreateCommand();
        command.CommandText = """
            SELECT UserID, Username, Email, Role
            FROM Users
            WHERE Username LIKE $pattern ESCAPE '\'
            ORDER BY Username
            LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$pattern", "%" + escaped + "%");
        command.Parameters.AddWithValue("$limit", maxResults);

        var results = new List<UserRecord>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new UserRecord(
                reader.GetInt32(0),
                reader.GetString(1),
                reader.GetString(2),
                Enum.TryParse<UserRole>(reader.GetString(3), true, out var role)
                    ? role
                    : UserRole.User));
        }

        return results;
    }

    private static string EscapeLikePattern(string input) =>
        input
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal);
}
