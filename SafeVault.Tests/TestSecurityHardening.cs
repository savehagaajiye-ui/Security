using NUnit.Framework;
using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;
using SafeVault.Web;

namespace SafeVault.Tests;

/// <summary>
/// Activity 3: regression tests for SQL injection and XSS fixes discovered in hardening.
/// </summary>
[TestFixture]
public class TestSecurityHardening
{
    private UserRepository _repository = null!;
    private AuthenticationService _auth = null!;
    private UserSearchService _search = null!;
    private UserContentRenderer _renderer = null!;

    private const string Password = "Str0ng!Pass";

    [SetUp]
    public void SetUp()
    {
        _repository = new UserRepository();
        _auth = new AuthenticationService(_repository);
        _search = new UserSearchService(_repository);
        _renderer = new UserContentRenderer(_repository);
    }

    [TearDown]
    public void TearDown()
    {
        _repository.Dispose();
    }

    [Test]
    public void TestSearchRejectsSqlInjectionPayloads()
    {
        Assert.That(_auth.Register("alice", "alice@example.com", Password).Success, Is.True);
        Assert.That(_auth.Register("bob", "bob@example.com", Password).Success, Is.True);
        var baselineCount = _repository.GetUserCount();

        string[] injectionTerms =
        [
            "alice' OR '1'='1",
            "'; DROP TABLE Users;--",
            "%'; SELECT * FROM Users;--",
            "'; DROP TABLE Users;--"
        ];

        foreach (var term in injectionTerms)
        {
            var results = _search.SearchByUsername(term);
            Assert.That(results, Is.Empty,
                $"Search must not return rows for injection term: {term}");
        }

        // Table still intact; legitimate search still works
        Assert.That(_repository.GetUserCount(), Is.EqualTo(baselineCount));
        Assert.That(_search.SearchByUsername("ali").Select(u => u.Username), Does.Contain("alice"));
    }

    [Test]
    public void TestSearchTreatsLikeWildcardsAsLiterals()
    {
        Assert.That(_auth.Register("a_user", "a_user@example.com", Password).Success, Is.True);
        Assert.That(_auth.Register("abuser", "abuser@example.com", Password).Success, Is.True);

        // Underscore is a LIKE wildcard unless escaped — must match literal underscore only
        var results = _search.SearchByUsername("a_user");
        Assert.That(results.Select(r => r.Username), Is.EquivalentTo(new[] { "a_user" }));
    }

    [Test]
    public void TestXssPayloadsAreEncodedInRenderedHtml()
    {
        // Bypass strict username rules by inserting via raw SQL would be unrealistic;
        // instead verify the encoder/renderer neutralize markup that could appear in content.
        string[] xssPayloads =
        [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert(1)>",
            "\"><script>alert(1)</script>",
            "<svg onload=alert(1)>"
        ];

        foreach (var payload in xssPayloads)
        {
            var encoded = SecureHtml.Encode(payload);
            Assert.That(encoded, Does.Not.Contain("<script"));
            Assert.That(encoded, Does.Not.Contain("<img"));
            Assert.That(encoded, Does.Not.Contain("<svg"));
            Assert.That(encoded, Does.Contain("&lt;"));

            var card = SecureHtml.FormatUserCard(payload, "evil@example.com");
            // Encoded text may still mention "onerror=" as characters, but must not contain raw tags
            Assert.That(card, Does.Not.Contain("<script"));
            Assert.That(card, Does.Not.Contain("<img"));
            Assert.That(card, Does.Not.Contain("<svg"));
            Assert.That(card, Does.Contain("&lt;"));
            Assert.That(card, Does.Contain("data-user=\""));
            // Attribute value must be encoded (no raw < inside the attribute)
            Assert.That(card, Does.Not.Match(@"data-user=""[^""]*<"));
        }
    }

    [Test]
    public void TestProfileAndSearchHtmlNeverEmitRawScriptTags()
    {
        Assert.That(_auth.Register("carol", "carol@example.com", Password).Success, Is.True);

        var profile = _renderer.RenderProfile("carol");
        Assert.That(profile, Does.Contain("carol"));
        Assert.That(profile, Does.Not.Contain("<script"));

        var results = _renderer.RenderSearchResults("car");
        Assert.That(results, Does.Contain("carol"));
        Assert.That(results, Does.Not.Contain("<script"));

        // Malicious search terms produce empty encoded results, not executable markup
        var poisoned = _renderer.RenderSearchResults("<script>alert(1)</script>");
        Assert.That(poisoned, Is.EqualTo("<ul class=\"results\"></ul>"));
    }

    [Test]
    public void TestCannotSelfRegisterAsAdmin()
    {
        // Public Register no longer accepts a role argument — always User
        var result = _auth.Register("mallory", "mallory@example.com", Password);
        Assert.That(result.Success, Is.True);
        Assert.That(result.Role, Is.EqualTo(UserRole.User));

        var stored = _repository.GetUserByUsername("mallory");
        Assert.That(stored!.Role, Is.EqualTo(UserRole.User));

        var login = _auth.Login("mallory", Password);
        Assert.That(AuthorizationService.CanAccessAdminDashboard(login.Principal), Is.False);
    }

    [Test]
    public void TestPrivilegeEscalationBlockedWithoutAdminActor()
    {
        Assert.That(_auth.Register("dave", "dave@example.com", Password).Success, Is.True);
        var dave = _auth.Login("dave", Password).Principal;

        var escalate = _auth.ProvisionUser(
            "eve_admin",
            "eve@example.com",
            Password,
            UserRole.Admin,
            actor: dave);

        Assert.That(escalate.Success, Is.False);
        Assert.That(_repository.GetUserByUsername("eve_admin"), Is.Null);
    }

    [Test]
    public void TestBootstrapAndAdminProvisioning()
    {
        var bootstrap = _auth.ProvisionUser(
            "root",
            "root@example.com",
            Password,
            UserRole.Admin,
            actor: null);

        Assert.That(bootstrap.Success, Is.True);
        Assert.That(bootstrap.Role, Is.EqualTo(UserRole.Admin));

        var root = _auth.Login("root", Password).Principal;
        Assert.That(AuthorizationService.CanAccessAdminDashboard(root), Is.True);

        var secondAdmin = _auth.ProvisionUser(
            "ops",
            "ops@example.com",
            Password,
            UserRole.Admin,
            actor: root);

        Assert.That(secondAdmin.Success, Is.True);

        var dashboard = _renderer.RenderAdminDashboard(root);
        Assert.That(dashboard, Is.Not.Null);
        Assert.That(dashboard, Does.Contain("Admin Dashboard"));
        Assert.That(dashboard, Does.Not.Contain("<script"));
    }

    [Test]
    public void TestAdminDashboardDeniedForNonAdmin()
    {
        Assert.That(_auth.Register("frank", "frank@example.com", Password).Success, Is.True);
        var frank = _auth.Login("frank", Password).Principal;

        Assert.That(_renderer.RenderAdminDashboard(frank), Is.Null);
        Assert.That(_renderer.RenderAdminDashboard(null), Is.Null);
    }
}
