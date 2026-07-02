# SECURITY ASSESSMENT REPORT
## OWASPDotNetLab — ASP.NET Core MVC Static Application Security Review

- Project: OWASPDotNetLab
- Type: ASP.NET Core MVC
- Repo Path: c:\Users\HP\OneDrive\Documents\GitHub\vulnerable-dotnet-projec
- Branch: Vulnerability_&_remediation_.net_TW
- Assessment Type: SAST — assessment only
- Assessment Date: 2026-07-02
- Reviewer Role: Senior Application Security Engineer

---

## Executive Summary

A static review of the current ASP.NET Core MVC project identified 4 confirmed findings with 1 Critical, 2 High, and 1 Medium severity issue. The most significant issue is the direct disclosure of hard-coded secrets through an unauthenticated endpoint, followed by broken access control in the user profile APIs and insecure deserialization of untrusted JSON. The current implementation does not show exploitable raw SQL injection, Html.Raw-based XSS, or unrestricted file upload sinks in the reviewed code paths; those classes were not observed in the present implementation.

Overall Risk Rating: High.

---

## Risk Matrix

| Severity | Count |
| --- | ---: |
| Critical | 1 |
| High | 2 |
| Medium | 1 |
| Low | 0 |
| Total | 4 |

---

## Vulnerability Findings

### F-001 — Hard-coded secrets exposed through diagnostic endpoint
- CWE ID: CWE-798
- OWASP Top 10 (2021): A02:2021 Cryptographic Failures; A05:2021 Security Misconfiguration
- Severity: Critical
- Affected File: OWASPDotNetLab/Controllers/VulnerabilityController.cs
- Affected Method: Secrets()
- Confidence: High (98%)
- Vulnerable Code Snippet:
  - File: OWASPDotNetLab/Controllers/VulnerabilityController.cs:17-18, 170-176
  - Snippet:
    ```csharp
    private const string ApiKey = "SUPER_SECRET_API_KEY";
    private const string JwtSecret = "HARDCODED_JWT_SECRET";

    [HttpGet("/api/secrets")]
    public IActionResult Secrets()
    {
        return Ok(new
        {
            apiKey = ApiKey,
            jwtSecret = JwtSecret
        });
    }
    ```
- Root Cause: Secrets are embedded directly in source and returned by an unauthenticated endpoint without any masking or authorization control.
- Exploitation Scenario: An attacker can call `curl http://host/api/secrets` and immediately receive application secrets, which may be used to forge tokens or impersonate third-party integrations.
- Business Impact: Full credential compromise, token forgery, and abuse of external services.
- Recommended Remediation: Remove hard-coded secrets from source, move them to a secrets manager or environment variables, and delete or protect diagnostic endpoints that expose them.

### F-002 — Broken access control and IDOR on user profile endpoints
- CWE ID: CWE-639
- OWASP Top 10 (2021): A01:2021 Broken Access Control
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/UserController.cs
- Affected Method: Profile(int id), GetUser(int id)
- Confidence: High (99%)
- Vulnerable Code Snippet:
  - File: OWASPDotNetLab/Controllers/UserController.cs:33-50
  - Snippet:
    ```csharp
    [HttpGet("/api/profile/{id}")]
    [Authorize]
    public IActionResult Profile(int id)
    {
        var user = _users.GetById(id);
        if (user == null) return NotFound();
        return Ok(user);
    }

    [HttpGet("/api/user/{id}")]
    public IActionResult GetUser(int id)
    {
        var user = _users.GetById(id);
        if (user == null) return NotFound();
        return Ok(user);
    }
    ```
- Root Cause: The profile endpoint does not verify that the authenticated user is allowed to view the requested account, and the second endpoint is completely unauthenticated.
- Exploitation Scenario: An authenticated user can request `/api/profile/2` to view another user’s profile, or an anonymous user can request `/api/user/3` to enumerate user records.
- Business Impact: Unauthorized disclosure of user profile data and privacy violations.
- Recommended Remediation: Enforce authorization per resource, compare the caller’s identity with the requested resource, and restrict the endpoint to authenticated users with the appropriate role or ownership claim.

### F-003 — Insecure deserialization via TypeNameHandling.Auto
- CWE ID: CWE-502
- OWASP Top 10 (2021): A08:2021 Software and Data Integrity Failures
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/VulnerabilityController.cs
- Affected Method: Deserialize([FromBody] object payload)
- Confidence: High (96%)
- Vulnerable Code Snippet:
  - File: OWASPDotNetLab/Controllers/VulnerabilityController.cs:154-164
  - Snippet:
    ```csharp
    [HttpPost("/api/deserialize")]
    public IActionResult Deserialize([FromBody] object payload)
    {
        var settings = new JsonSerializerSettings
        {
            TypeNameHandling = TypeNameHandling.Auto
        };
        var obj = JsonConvert.DeserializeObject(payload?.ToString() ?? "{}", settings);
        return Ok(obj);
    }
    ```
- Root Cause: Untrusted JSON is deserialized with type metadata enabled, which can allow object instantiation or gadget-based exploitation depending on the runtime environment.
- Exploitation Scenario: A hostile client can post crafted JSON with `$type` metadata to trigger unsafe object creation or denial-of-service behavior.
- Business Impact: Remote code execution or application compromise in unsafe runtime conditions, as well as data integrity issues.
- Recommended Remediation: Disable type-name handling, deserialize to a known DTO, and avoid dynamic object instantiation from request bodies.

### F-004 — Plaintext passwords in seeded user data
- CWE ID: CWE-256
- OWASP Top 10 (2021): A02:2021 Cryptographic Failures
- Severity: Medium
- Affected File: OWASPDotNetLab/Data/DbSeeder.cs
- Affected Method: Seed(AppDbContext)
- Confidence: High (95%)
- Vulnerable Code Snippet:
  - File: OWASPDotNetLab/Data/DbSeeder.cs:20-25
  - Snippet:
    ```csharp
    context.Users.AddRange(
        new User { Id = 1, Username = "alice", Password = "alice123", Email = "alice@owasp.local", Role = "USER",  Balance = 500.00m },
        new User { Id = 2, Username = "bob",   Password = "bob123",   Email = "bob@owasp.local",   Role = "USER",  Balance = 300.00m },
        new User { Id = 3, Username = "admin", Password = "admin123", Email = "admin@owasp.local", Role = "ADMIN", Balance = 99999.99m }
    );
    ```
- Root Cause: User credentials are stored in cleartext in seed data and therefore are exposed to anyone with database or source access.
- Exploitation Scenario: An attacker who reads the seeded database or obtains a backup can immediately authenticate as the seeded accounts.
- Business Impact: Credential compromise and privilege abuse through default or seeded accounts.
- Recommended Remediation: Remove plaintext credentials from seed data, generate password hashes during initialization, and avoid shipping default accounts in application data.

---

## OWASP Top 10 Mapping

| OWASP Category | Findings |
| --- | --- |
| A01:2021 Broken Access Control | F-002 |
| A02:2021 Cryptographic Failures | F-001, F-004 |
| A05:2021 Security Misconfiguration | F-001 |
| A08:2021 Software and Data Integrity Failures | F-003 |

---

## CWE Mapping

| CWE | Title | Findings |
| --- | --- | --- |
| CWE-256 | Plaintext Storage of a Password | F-004 |
| CWE-502 | Deserialization of Untrusted Data | F-003 |
| CWE-639 | Authorization Bypass Through User-Controlled Key | F-002 |
| CWE-798 | Use of Hard-coded Credentials | F-001 |

---

## Dependency Risk Assessment

| Package | Current Version | Risk | Recommendation |
| --- | --- | --- | --- |
| Microsoft.EntityFrameworkCore | 8.0.0 | Low | Keep current; verify against the target runtime and update periodically. |
| Microsoft.EntityFrameworkCore.InMemory | 8.0.0 | Low | Use only for development and testing; do not rely on it for production. |
| Microsoft.EntityFrameworkCore.SqlServer | 8.0.0 | Low | Keep current; ensure connection strings are managed through secrets and not source-controlled. |
| Microsoft.EntityFrameworkCore.Tools | 8.0.0 | Low | Keep current; use it only in development. |
| Newtonsoft.Json | 13.0.3 | Medium | Keep current and ensure type-name handling is disabled; prefer System.Text.Json for new code. |
| packages.lock.json | Not present | Medium | Commit a lock file and enable reproducible dependency restore. |

---

## Secure Coding Recommendations

1. Remove hard-coded secrets from source and expose them only through a protected secret-management path.
2. Remove or protect diagnostic endpoints that return configuration or secrets.
3. Enforce resource-based authorization checks for user profile and account-management APIs.
4. Reject untrusted deserialization payloads and deserialize only to explicit DTOs.
5. Eliminate plaintext passwords from seed data and initialize password hashes instead.
6. Keep authentication cookies protected with Secure, HttpOnly, and SameSite settings.
7. Validate the environment and avoid developer-only error pages in non-development deployments.
8. Prefer explicit allow-lists for outbound network calls and avoid accepting arbitrary URLs from clients.
9. Maintain a lock file and review dependencies regularly with package vulnerability scanning.
10. Add automated tests for authorization, deserialization, and secret-leakage regressions.

---

## Priority Remediation Roadmap

### Phase 1 – Critical
- Remove the /api/secrets endpoint and eliminate hard-coded secrets from source.
- Rotate any exposed credentials and move them to a secrets manager.

### Phase 2 – High
- Add resource ownership checks to the user profile APIs and enforce authentication for all sensitive endpoints.
- Replace insecure deserialization with explicit DTO parsing and disable type-name handling.

### Phase 3 – Medium
- Replace plaintext seed credentials with hashed values and remove default administrator accounts from seed data.
- Add automated regression tests for authorization and secret exposure.

### Phase 4 – Low
- Add dependency lock-file management and periodic package review.
- Standardize secret and configuration handling across the application.

---

## Confidence Summary

| Finding | Confidence |
| --- | --- |
| F-001 | High |
| F-002 | High |
| F-003 | High |
| F-004 | High |

---

*End of report.*
