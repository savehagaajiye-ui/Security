# Activity 3 — SafeVault Security Hardening Summary

## Vulnerabilities identified

| ID | Issue | Risk | Where it appeared |
|----|--------|------|-------------------|
| V1 | **SQL injection via string concatenation** in user search (`WHERE Username LIKE '%" + term + "%'`) | Attackers could alter query logic, dump rows, or destroy tables | Draft search feature reviewed during hardening |
| V2 | **XSS via unencoded user content** in HTML (`"<div>" + username + "</div>"`) | Stored/reflected scripts could run in victims’ browsers | Profile cards, search results, admin welcome text |
| V3 | **Privilege escalation on registration** | Callers could pass `UserRole.Admin` and self-assign admin | `AuthenticationService.Register` |

## Fixes applied

### V1 — Parameterized search
- Added `UserSearchService` with bound parameters (`$pattern`, `$limit`).
- Escaped LIKE metacharacters (`%`, `_`, `\`) so user input cannot widen patterns.
- Reject terms that fail malicious-content checks.

### V2 — Output encoding
- Added `SecureHtml.Encode` / `EncodeAttribute` / `FormatUserCard`.
- `UserContentRenderer` encodes all dynamic profile, search, and dashboard markup.
- Form display paths continue to use `InputValidator.SanitizeInput` (HTML encode).

### V3 — Role assignment control
- Public `Register` always assigns `UserRole.User` (no role parameter).
- `ProvisionUser` creates elevated accounts only for an authenticated admin, or as a one-time empty-database bootstrap.

## Tests confirming the fixes

`SafeVault.Tests/TestSecurityHardening.cs` simulates:

- SQL injection search terms (no rows, schema intact)
- LIKE wildcard abuse (`a_user` vs `abuser`)
- XSS payloads encoded in HTML cards/profiles
- Self-registration cannot become admin
- Non-admin cannot provision admins
- Bootstrap + admin dashboard authorization

Run: `dotnet test`

## How Copilot assisted

- Flagged concatenation-based SQL and raw HTML interpolation as high-risk patterns.
- Suggested parameterized queries, HTML encoding, and separating public registration from privileged provisioning.
- Generated attack-scenario unit tests (injection strings, script tags, unauthorized role grants) used as regression coverage after each fix.
