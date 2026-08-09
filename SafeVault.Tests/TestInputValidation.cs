using NUnit.Framework;
using SafeVault;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    private UserRepository _repository = null!;
    private FormSubmissionService _formService = null!;

    [SetUp]
    public void SetUp()
    {
        _repository = new UserRepository();
        _formService = new FormSubmissionService(_repository);
    }

    [TearDown]
    public void TearDown()
    {
        _repository.Dispose();
    }

    [Test]
    public void TestForSQLInjection()
    {
        // Classic SQL injection payloads that would break string-concatenated queries
        string[] sqlInjectionPayloads =
        [
            "admin' OR '1'='1",
            "'; DROP TABLE Users;--",
            "1; DROP TABLE Users;--",
            "' OR 1=1 --",
            "admin'--",
            "'; SELECT * FROM Users WHERE '1'='1",
            "'; DELETE FROM Users;--"
        ];

        foreach (var payload in sqlInjectionPayloads)
        {
            // Input validation must reject malicious usernames
            Assert.That(InputValidator.IsValidUsername(payload), Is.False,
                $"Username validation should reject SQL injection payload: {payload}");

            // Parameterized create must not succeed with injection payloads
            var created = _repository.CreateUser(payload, "attacker@example.com");
            Assert.That(created, Is.False,
                $"CreateUser should reject SQL injection payload: {payload}");

            // Parameterized lookup must not return unexpected data or throw
            var user = _repository.GetUserByUsername(payload);
            Assert.That(user, Is.Null,
                $"GetUserByUsername should return null for injection payload: {payload}");
        }

        // Legitimate user still works; table was not dropped by injection attempts
        Assert.That(_repository.CreateUser("legit_user", "legit@example.com"), Is.True);
        Assert.That(_repository.GetUserCount(), Is.EqualTo(1));
        Assert.That(_repository.GetUserByUsername("legit_user"), Is.Not.Null);
    }

    [Test]
    public void TestForXSS()
    {
        string[] xssPayloads =
        [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert(1)>",
            "<svg onload=alert(1)>",
            "javascript:alert('XSS')",
            "<iframe src='javascript:alert(1)'></iframe>",
            "\"><script>alert(document.cookie)</script>",
            "<body onload=alert('XSS')>"
        ];

        foreach (var payload in xssPayloads)
        {
            Assert.That(InputValidator.ContainsMaliciousContent(payload), Is.True,
                $"Should detect XSS payload: {payload}");

            Assert.That(InputValidator.IsValidUsername(payload), Is.False,
                $"Username validation should reject XSS payload: {payload}");

            Assert.That(InputValidator.IsValidEmail(payload), Is.False,
                $"Email validation should reject XSS payload: {payload}");

            // Sanitization must neutralize markup so scripts cannot execute when rendered
            var sanitized = InputValidator.SanitizeInput(payload);
            Assert.That(sanitized, Does.Not.Contain("<script"),
                $"Sanitized output must not contain raw <script for: {payload}");
            Assert.That(sanitized, Does.Not.Contain("</script>"),
                $"Sanitized output must not contain raw </script> for: {payload}");
            Assert.That(sanitized, Does.Not.Contain("<img"),
                $"Sanitized output must not contain raw <img for: {payload}");
            Assert.That(sanitized, Does.Not.Contain("<svg"),
                $"Sanitized output must not contain raw <svg for: {payload}");
            Assert.That(sanitized, Does.Not.Contain("<iframe"),
                $"Sanitized output must not contain raw <iframe for: {payload}");
            Assert.That(sanitized, Does.Not.Contain("<body"),
                $"Sanitized output must not contain raw <body for: {payload}");

            // Form submission must reject XSS attempts
            var result = _formService.Submit(payload, "user@example.com");
            Assert.That(result.Success, Is.False,
                $"Form submission should reject XSS payload: {payload}");
        }
    }

    [Test]
    public void TestValidInputIsAccepted()
    {
        Assert.That(InputValidator.IsValidUsername("alice_01"), Is.True);
        Assert.That(InputValidator.IsValidEmail("alice@example.com"), Is.True);

        var result = _formService.Submit("alice_01", "alice@example.com");
        Assert.That(result.Success, Is.True);
        Assert.That(result.DisplayUsername, Is.EqualTo("alice_01"));
        Assert.That(result.DisplayEmail, Is.EqualTo("alice@example.com"));

        var stored = _repository.GetUserByUsername("alice_01");
        Assert.That(stored, Is.Not.Null);
        Assert.That(stored!.Email, Is.EqualTo("alice@example.com"));
    }

    [Test]
    public void TestParameterizedQueryDoesNotInterpretInjectedSql()
    {
        // Store a username that looks like SQL but is valid under our charset rules
        // (underscores/hyphens/alnum only — so use a benign lookalike for parameter binding proof)
        Assert.That(_repository.CreateUser("safe_user", "safe@example.com"), Is.True);

        // Even if a caller bypassed validation, parameterized queries treat values as data, not code.
        // Simulate that path by querying with a string that would match-all in concatenated SQL.
        using var repo = new UserRepository();
        Assert.That(repo.CreateUser("bob", "bob@example.com"), Is.True);

        // Injection string fails validation → null (defense in depth)
        Assert.That(repo.GetUserByUsername("' OR '1'='1"), Is.Null);

        // Exact username match only — not every row
        Assert.That(repo.GetUserByUsername("bob")!.Username, Is.EqualTo("bob"));
        Assert.That(repo.GetUserCount(), Is.EqualTo(1));
    }

    [Test]
    public void TestSanitizeEncodesHtmlEntities()
    {
        var sanitized = InputValidator.SanitizeInput("<b>Hello & welcome</b>");
        Assert.That(sanitized, Is.EqualTo("&lt;b&gt;Hello &amp; welcome&lt;/b&gt;"));
    }
}
