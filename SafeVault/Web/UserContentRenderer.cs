using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Web;

/// <summary>
/// Renders user-facing HTML. Activity 3 fix: earlier drafts interpolated raw
/// usernames/emails into markup (XSS). All dynamic content is HTML-encoded.
/// </summary>
public class UserContentRenderer
{
    private readonly UserRepository _repository;
    private readonly UserSearchService _search;

    public UserContentRenderer(UserRepository repository)
    {
        _repository = repository;
        _search = new UserSearchService(repository);
    }

    /// <summary>
    /// Renders a profile snippet. Rejects missing users; encodes all output.
    /// </summary>
    public string RenderProfile(string? username)
    {
        if (!InputValidator.IsValidUsername(username))
        {
            return SecureHtml.Encode("Profile not found.");
        }

        var user = _repository.GetUserByUsername(username!);
        if (user is null)
        {
            return SecureHtml.Encode("Profile not found.");
        }

        return SecureHtml.FormatUserCard(user.Username, user.Email);
    }

    /// <summary>
    /// Renders search results as encoded HTML list items.
    /// </summary>
    public string RenderSearchResults(string? searchTerm)
    {
        var matches = _search.SearchByUsername(searchTerm);
        if (matches.Count == 0)
        {
            return "<ul class=\"results\"></ul>";
        }

        var items = matches.Select(u =>
            "<li>" + SecureHtml.FormatUserCard(u.Username, u.Email) + "</li>");

        return "<ul class=\"results\">" + string.Join(string.Empty, items) + "</ul>";
    }

    /// <summary>
    /// Admin dashboard HTML — only when the caller is authorized.
    /// </summary>
    public string? RenderAdminDashboard(UserPrincipal? principal)
    {
        var authz = AuthorizationService.Authorize(principal, AuthorizationService.AdminDashboard);
        if (!authz.IsAllowed)
        {
            return null;
        }

        var heading = SecureHtml.Encode("Admin Dashboard");
        var welcome = SecureHtml.Encode($"Welcome, {principal!.Username}");
        return $"<section><h1>{heading}</h1><p>{welcome}</p></section>";
    }
}
