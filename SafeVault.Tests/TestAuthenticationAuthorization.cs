using NUnit.Framework;
using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthenticationAuthorization
{
    private UserRepository _repository = null!;
    private AuthenticationService _auth = null!;

    private const string StrongPassword = "Str0ng!Pass";
    private const string AdminPassword = "Adm1n!Secret";

    [SetUp]
    public void SetUp()
    {
        _repository = new UserRepository();
        _auth = new AuthenticationService(_repository);
    }

    [TearDown]
    public void TearDown()
    {
        _repository.Dispose();
    }

    [Test]
    public void TestSuccessfulLoginWithHashedPassword()
    {
        var registration = _auth.Register("alice", "alice@example.com", StrongPassword);
        Assert.That(registration.Success, Is.True);

        var login = _auth.Login("alice", StrongPassword);
        Assert.That(login.Success, Is.True);
        Assert.That(login.Principal, Is.Not.Null);
        Assert.That(login.Principal!.Username, Is.EqualTo("alice"));
        Assert.That(login.Principal.Role, Is.EqualTo(UserRole.User));

        // Password must be stored hashed, never plaintext
        var credentials = _repository.GetUserCredentials("alice");
        Assert.That(credentials, Is.Not.Null);
        Assert.That(credentials!.PasswordHash, Does.Not.Contain(StrongPassword));
        Assert.That(credentials.PasswordHash, Does.StartWith("$2"));
    }

    [Test]
    public void TestInvalidLoginAttempts()
    {
        Assert.That(_auth.Register("bob", "bob@example.com", StrongPassword).Success, Is.True);

        var wrongPassword = _auth.Login("bob", "WrongPass1");
        Assert.That(wrongPassword.Success, Is.False);
        Assert.That(wrongPassword.Principal, Is.Null);
        Assert.That(wrongPassword.Message, Is.EqualTo("Invalid username or password."));

        var unknownUser = _auth.Login("nobody", StrongPassword);
        Assert.That(unknownUser.Success, Is.False);
        Assert.That(unknownUser.Message, Is.EqualTo("Invalid username or password."));

        var emptyPassword = _auth.Login("bob", "");
        Assert.That(emptyPassword.Success, Is.False);

        var injectionUsername = _auth.Login("admin' OR '1'='1", StrongPassword);
        Assert.That(injectionUsername.Success, Is.False);
    }

    [Test]
    public void TestWeakPasswordRejectedAtRegistration()
    {
        var result = _auth.Register("carol", "carol@example.com", "short");
        Assert.That(result.Success, Is.False);
        Assert.That(_repository.GetUserByUsername("carol"), Is.Null);
    }

    [Test]
    public void TestAdminCanAccessAdminDashboard()
    {
        Assert.That(
            _auth.ProvisionUser("admin", "admin@example.com", AdminPassword, UserRole.Admin, actor: null).Success,
            Is.True);

        var login = _auth.Login("admin", AdminPassword);
        Assert.That(login.Success, Is.True);

        Assert.That(AuthorizationService.CanAccessAdminDashboard(login.Principal), Is.True);
        Assert.That(AuthorizationService.IsAdmin(login.Principal), Is.True);

        var authz = AuthorizationService.Authorize(login.Principal, AuthorizationService.AdminDashboard);
        Assert.That(authz.IsAllowed, Is.True);
    }

    [Test]
    public void TestRegularUserDeniedAdminDashboard()
    {
        Assert.That(_auth.Register("dave", "dave@example.com", StrongPassword).Success, Is.True);

        var login = _auth.Login("dave", StrongPassword);
        Assert.That(login.Success, Is.True);
        Assert.That(login.Principal!.Role, Is.EqualTo(UserRole.User));

        Assert.That(AuthorizationService.CanAccessAdminDashboard(login.Principal), Is.False);

        var authz = AuthorizationService.Authorize(login.Principal, AuthorizationService.AdminDashboard);
        Assert.That(authz.IsAllowed, Is.False);
        Assert.That(authz.Message, Does.Contain("Admin role required"));
    }

    [Test]
    public void TestUnauthorizedAccessWithoutAuthentication()
    {
        var dashboard = AuthorizationService.Authorize(null, AuthorizationService.AdminDashboard);
        Assert.That(dashboard.IsAllowed, Is.False);
        Assert.That(dashboard.Message, Does.Contain("Authentication required"));

        Assert.That(AuthorizationService.CanAccessAdminDashboard(null), Is.False);
        Assert.That(AuthorizationService.IsInRole(null, UserRole.User), Is.False);
    }

    [Test]
    public void TestRoleBasedAccessToUserFeatures()
    {
        // Bootstrap admin before other accounts exist
        Assert.That(
            _auth.ProvisionUser("root", "root@example.com", AdminPassword, UserRole.Admin, actor: null).Success,
            Is.True);
        var adminLogin = _auth.Login("root", AdminPassword);

        Assert.That(_auth.Register("erin", "erin@example.com", StrongPassword).Success, Is.True);
        var userLogin = _auth.Login("erin", StrongPassword);

        Assert.That(
            AuthorizationService.Authorize(userLogin.Principal, AuthorizationService.UserProfile).IsAllowed,
            Is.True);
        Assert.That(
            AuthorizationService.Authorize(userLogin.Principal, AuthorizationService.VaultRecords).IsAllowed,
            Is.True);

        // Admins can use user features and the admin dashboard
        Assert.That(
            AuthorizationService.Authorize(adminLogin.Principal, AuthorizationService.VaultRecords).IsAllowed,
            Is.True);
        Assert.That(
            AuthorizationService.Authorize(adminLogin.Principal, AuthorizationService.AdminDashboard).IsAllowed,
            Is.True);
    }

    [Test]
    public void TestPasswordHasherRoundTrip()
    {
        var hash = PasswordHasher.HashPassword(StrongPassword);
        Assert.That(PasswordHasher.VerifyPassword(StrongPassword, hash), Is.True);
        Assert.That(PasswordHasher.VerifyPassword("other-password", hash), Is.False);
        Assert.That(PasswordHasher.VerifyPassword(StrongPassword, "not-a-hash"), Is.False);
    }
}
