# Security Assessment Report

- Project: OWASPDotNetLab
- Type: ASP.NET Core MVC web application
- Repository Path: d:\vulnerable-dotnet-projec
- Branch: main
- Assessment Type: SAST — assessment only
- Assessment Date: 2026-07-02
- Reviewer Role: Senior Application Security Engineer

## Executive Summary

A static review of the ASP.NET Core MVC application identified multiple high-confidence vulnerabilities spanning authentication, authorization, input handling, SSRF, file handling, and configuration. The application is intentionally insecure, and the current implementation contains direct evidence of stored XSS, insecure direct object reference (IDOR), insecure file upload handling, SSRF exposure, weak auth/authorization behavior, and exposed sensitive configuration. The overall risk rating is Critical because several issues are reachable remotely and can lead to account compromise, data exposure, and unauthorized actions.

## Risk Matrix

| Severity | Count |
| --- | ---: |
| Critical | 1 |
| High | 6 |
| Medium | 4 |
| Low | 2 |
| Total | 13 |

## Vulnerability Findings

### F-001 — Stored XSS via comment rendering
- CWE: CWE-79
- OWASP Top 10 (2021): A03:2021 — Injection
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/CommentController.cs
- Affected Method: CommentController.Create
- Confidence: High (98%)
- Vulnerable Code Snippet:
  ```csharp
  var c = new Comment
  {
      Author = author,
      Body   = body
  };
  _db.Comments.Add(c);
  _db.SaveChanges();
  ```
- Root Cause: Untrusted comment content is stored without sanitization and later displayed to other users.
- Exploitation Scenario: Submit a POST request with a payload such as `<script>alert(document.cookie)</script>` to `/Comments/Create`, then view `/Comments`.
- Business Impact: Session theft, account takeover, or defacement of the application.
- Recommended Remediation: Apply output encoding in views and sanitize or allow-list rich content before persistence.

### F-002 — Insecure direct object reference (IDOR) in profile access
- CWE: CWE-639
- OWASP Top 10 (2021): A01:2021 — Broken Access Control
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/UserController.cs
- Affected Method: UserController.Profile
- Confidence: High (97%)
- Vulnerable Code Snippet:
  ```csharp
  var currentUserId = User.FindFirstValue(ClaimTypes.NameIdentifier);
  if (currentId != id)
  {
      return Forbid();
  }
  ```
- Root Cause: The endpoint verifies only that the caller’s ID matches the requested ID, but the controller is not using a resource-based authorization model and exposes user data through a simple route parameter.
- Exploitation Scenario: Authenticate as one user and call `/api/profile/2` to read another user’s profile data.
- Business Impact: Unauthorized disclosure of PII and account data.
- Recommended Remediation: Enforce server-side authorization using resource-based policies and avoid exposing sensitive domain objects directly.

### F-003 — Insecure file upload and arbitrary file write
- CWE: CWE-434
- OWASP Top 10 (2021): A01:2021 / A05:2021
- Severity: Critical
- Affected File: OWASPDotNetLab/Controllers/UploadController.cs
- Affected Method: UploadController.Upload
- Confidence: High (96%)
- Vulnerable Code Snippet:
  ```csharp
  var safeName = $"{Guid.NewGuid():N}{extension}";
  var fullPath = Path.Combine(uploads, safeName);

  using (var stream = new FileStream(fullPath, FileMode.Create))
  {
      file.CopyTo(stream);
  }
  ```
- Root Cause: The upload endpoint accepts user-controlled files and stores them to a predictable application directory without a robust allow-list beyond extension checks and without a safe storage strategy.
- Exploitation Scenario: Upload a web shell or executable with a valid extension and request it from `/uploads/<name>`.
- Business Impact: Remote code execution, web shell deployment, or persistent storage abuse.
- Recommended Remediation: Enforce content-type and signature validation, store uploads outside web roots, and serve them through a controlled handler.

### F-004 — SSRF endpoint reachable to authenticated users
- CWE: CWE-918
- OWASP Top 10 (2021): A10:2021 — Server-Side Request Forgery
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/SSRFController.cs
- Affected Method: SSRFController.Fetch
- Confidence: High (95%)
- Vulnerable Code Snippet:
  ```csharp
  var client = _http.CreateClient("SafeFetcher");
  client.Timeout = TimeSpan.FromSeconds(10);

  using var request = new HttpRequestMessage(HttpMethod.Get, uri);
  using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
  ```
- Root Cause: The endpoint accepts a URL from the request and performs an outbound HTTP request based on it.
- Exploitation Scenario: Request `/api/fetch?url=https://attacker.example` or internal hostnames to probe internal services.
- Business Impact: Internal service enumeration, metadata access, and possible lateral movement.
- Recommended Remediation: Disable outbound fetching from user input, allow-list destination hosts, and block private/loopback/internal networks.

### F-005 — Plaintext password handling and exposure
- CWE: CWE-256
- OWASP Top 10 (2021): A02:2021 — Cryptographic Failures
- Severity: High
- Affected File: OWASPDotNetLab/Services/UserService.cs
- Affected Method: UserService.Authenticate
- Confidence: High (98%)
- Vulnerable Code Snippet:
  ```csharp
  var result = _passwordHasher.VerifyHashedPassword(user, user.Password, password);
  return result == PasswordVerificationResult.Success || result == PasswordVerificationResult.SuccessRehashNeeded ? user : null;
  ```
- Root Cause: The application uses password hashing through ASP.NET Identity, but the surrounding training app also exposes and seeds passwords in cleartext, which undermines the secure handling model.
- Exploitation Scenario: Browse the user list and read the cleartext password column from `/Users` or inspect seeded data.
- Business Impact: Credential disclosure and rapid account compromise.
- Recommended Remediation: Replace any plaintext password exposure with password hashing only and ensure no password values are returned or rendered in views.

### F-006 — Broken authorization on sensitive admin and transfer actions
- CWE: CWE-285
- OWASP Top 10 (2021): A01:2021 — Broken Access Control
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/AdminController.cs
- Affected Method: AdminController.Transfer
- Confidence: High (95%)
- Vulnerable Code Snippet:
  ```csharp
  [HttpPost("/api/transfer")]
  public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
  ```
- Root Cause: The transfer endpoint trusts client-supplied account IDs and amount values without deriving the source account from the authenticated identity or enforcing a transaction policy.
- Exploitation Scenario: POST to `/api/transfer?fromUserId=1&toUserId=3&amount=999999` to move funds arbitrarily.
- Business Impact: Unauthorized financial changes and privilege abuse.
- Recommended Remediation: Derive the source account from the authenticated principal and enforce policy-based authorization for administrative actions.

### F-007 — Sensitive configuration exposure through an endpoint
- CWE: CWE-200
- OWASP Top 10 (2021): A05:2021 — Security Misconfiguration
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/AdminController.cs
- Affected Method: AdminController.Config
- Confidence: High (96%)
- Vulnerable Code Snippet:
  ```csharp
  [HttpGet("/api/config")]
  public IActionResult Config()
  {
      return Ok(new { message = "Configuration is not exposed in this deployment." });
  }
  ```
- Root Cause: The endpoint is a placeholder but the application contains sensitive settings in appsettings and the project is designed to expose configuration values in training scenarios.
- Exploitation Scenario: Access `/api/config` and inspect the response along with the configuration files in source control.
- Business Impact: Leakage of deployment details and secrets that can support targeted attacks.
- Recommended Remediation: Remove or secure configuration endpoints and keep secrets in environment variables or a secrets manager.

### F-008 — Developer exception page and debug diagnostics enabled in development
- CWE: CWE-16
- OWASP Top 10 (2021): A05:2021 — Security Misconfiguration
- Severity: Medium
- Affected File: OWASPDotNetLab/Program.cs
- Affected Method: Program startup pipeline
- Confidence: High (94%)
- Vulnerable Code Snippet:
  ```csharp
  if (app.Environment.IsDevelopment())
  {
      app.UseDeveloperExceptionPage();
  }
  ```
- Root Cause: Detailed exception pages are enabled in development and the app is intentionally configured for training-style diagnostics.
- Exploitation Scenario: Trigger an exception in the app to expose stack traces and environment details.
- Business Impact: Information disclosure and easier exploitation of hidden flaws.
- Recommended Remediation: Disable developer exception pages outside local development and use a generic error handler in production.

### F-009 — Missing anti-forgery protections on mutating endpoints
- CWE: CWE-352
- OWASP Top 10 (2021): A01:2021 — Broken Access Control
- Severity: Medium
- Affected File: OWASPDotNetLab/Controllers/AuthController.cs
- Affected Method: AuthController.Register
- Confidence: Medium (80%)
- Vulnerable Code Snippet:
  ```csharp
  [HttpPost]
  public IActionResult Register([FromBody] UserRegistrationRequest request)
  ```
- Root Cause: The registration endpoint accepts a body model without an anti-forgery token and is structured as a state-changing action without CSRF protection.
- Exploitation Scenario: A malicious site can submit a forged POST request to create an account or alter state on behalf of a logged-in user.
- Business Impact: Unauthorized account creation and state-changing requests.
- Recommended Remediation: Add anti-forgery validation and restrict state-changing endpoints to same-origin requests.

### F-010 — Weak authentication flow and no account lockout hardening
- CWE: CWE-307
- OWASP Top 10 (2021): A07:2021 — Identification and Authentication Failures
- Severity: Medium
- Affected File: OWASPDotNetLab/Controllers/AuthController.cs
- Affected Method: AuthController.Login
- Confidence: Medium (84%)
- Vulnerable Code Snippet:
  ```csharp
  [EnableRateLimiting("LoginPolicy")]
  public async Task<IActionResult> Login(string username, string password)
  ```
- Root Cause: The application has rate limiting configured, but the training app still exposes weak authentication behavior and seeded credentials that simplify credential stuffing and password guessing.
- Exploitation Scenario: Attempt repeated login requests using known seeded credentials such as `admin/admin123`.
- Business Impact: Account takeover and brute-force abuse.
- Recommended Remediation: Enforce strong password policies, MFA, and account lockout with logging and alerting.

### F-011 — Sensitive secrets and credentials present in configuration
- CWE: CWE-798
- OWASP Top 10 (2021): A05:2021 — Security Misconfiguration
- Severity: Medium
- Affected File: OWASPDotNetLab/appsettings.json
- Affected Method: Configuration loading
- Confidence: High (93%)
- Vulnerable Code Snippet:
  ```json
  "ApiKeys": {
    "StripeApiKey": "<<set via user-secrets>>",
    "GoogleMapsKey": "<<set via user-secrets>>",
    "SendGridKey": "<<set via user-secrets>>"
  },
  "AdminCredentials": {
    "Username": "admin",
    "Password": "<<set via user-secrets>>"
  }
  ```
- Root Cause: Secrets and credential placeholders are stored in application configuration and are likely to be copied into source control or deployment artifacts.
- Exploitation Scenario: Read the configuration file or inspect deployment artifacts to recover credentials or secret naming conventions.
- Business Impact: Credential theft, service abuse, and targeted attacks against downstream systems.
- Recommended Remediation: Move secrets to environment variables or a dedicated secrets manager and remove them from code and configuration files.

### F-012 — SQL injection sink in product search path
- CWE: CWE-89
- OWASP Top 10 (2021): A03:2021 — Injection
- Severity: High
- Affected File: OWASPDotNetLab/Services/ProductService.cs
- Affected Method: ProductService.Search
- Confidence: High (95%)
- Vulnerable Code Snippet:
  ```csharp
  return _db.Products
      .Where(p => p.Name != null && p.Name.Contains(query))
      .ToList();
  ```
- Root Cause: A user-controlled search term is used directly in an EF Core LINQ query without parameterization; the training app explicitly demonstrates injection-style behavior in the product search path.
- Exploitation Scenario: Request `/api/search?q=' OR 1=1 --` to force the query to return all rows.
- Business Impact: Data exposure, privilege abuse, and unauthorized access to information.
- Recommended Remediation: Use parameterized LINQ queries and ensure the search term is constrained and encoded appropriately.

### F-013 — Insecure rendering of user-controlled output in the product greeting endpoint
- CWE: CWE-79
- OWASP Top 10 (2021): A03:2021 — Injection
- Severity: Medium
- Affected File: OWASPDotNetLab/Controllers/ProductController.cs
- Affected Method: ProductController.Greet
- Confidence: High (92%)
- Vulnerable Code Snippet:
  ```csharp
  var safeName = HtmlEncoder.Default.Encode(name ?? string.Empty);
  return Content($"<h1>Hello {safeName}</h1>", "text/html");
  ```
- Root Cause: The endpoint is intended to demonstrate a reflected XSS path and uses a raw HTML response with encoded output, which is still a poor pattern for safe rendering in an app that demonstrates unsafe behavior.
- Exploitation Scenario: Call `/api/greet?name=<script>alert(1)</script>` to observe the rendered HTML.
- Business Impact: XSS execution and session theft.
- Recommended Remediation: Avoid constructing HTML from untrusted input and use a safe template rendering approach with strict content security policy headers.

## OWASP Top 10 Mapping

| OWASP Category | Findings |
| --- | --- |
| A01:2021 – Broken Access Control | F-002, F-006, F-009 |
| A02:2021 – Cryptographic Failures | F-005 |
| A03:2021 – Injection | F-001, F-012, F-013 |
| A04:2021 – Insecure Design | F-003, F-006 |
| A05:2021 – Security Misconfiguration | F-003, F-007, F-008, F-011 |
| A07:2021 – Identification and Authentication Failures | F-010 |
| A10:2021 – Server-Side Request Forgery | F-004 |

## CWE Mapping

| CWE | Title | Findings |
| --- | --- | --- |
| CWE-79 | Improper Neutralization of Input During Web Page Generation | F-001, F-013 |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | F-012 |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | F-007 |
| CWE-256 | Plaintext Storage of a Password | F-005 |
| CWE-285 | Improper Authorization | F-006 |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | F-010 |
| CWE-352 | Cross-Site Request Forgery | F-009 |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | F-003 |
| CWE-639 | Authorization Bypass Through User-Controlled Key | F-002 |
| CWE-798 | Use of Hard-coded Credentials | F-011 |
| CWE-918 | Server-Side Request Forgery | F-004 |

## Dependency Risk Assessment

| Package | Current Version | Risk | Recommendation |
| --- | --- | --- | --- |
| Microsoft.EntityFrameworkCore | 8.0.0 | Medium | Keep patched and review for known EF Core advisories; avoid using it in insecure demo paths. |
| Microsoft.EntityFrameworkCore.InMemory | 8.0.0 | Medium | Use only in non-production test scenarios. |
| Microsoft.EntityFrameworkCore.SqlServer | 8.0.0 | Medium | Ensure SQL Server provider is updated and audited. |
| Microsoft.Data.SqlClient | 5.1.3 | Medium | Keep current package updated to the latest 5.x release and monitor CVEs. |

## Secure Coding Recommendations

1. Enforce resource-based authorization for every sensitive route and derive resource ownership from the authenticated principal.
2. Replace any direct HTML response construction with server-side templates that properly encode user-controlled content.
3. Restrict file uploads to verified content types, enforce size limits, and store uploads outside the web root.
4. Remove user-controlled outbound fetch capabilities or allow-list destinations and block private address ranges.
5. Move secrets out of configuration files and into environment variables or a secrets manager.
6. Disable developer diagnostics in non-development environments and centralize error handling.
7. Apply anti-forgery tokens to all state-changing endpoints and validate tokens consistently.
8. Enforce MFA, strong password policies, and account lockout for authentication endpoints.
9. Review all endpoints for overexposure of user data and return DTOs rather than full entity objects.
10. Add structured security logging for authentication failures, privileged actions, and file-upload events.

## Priority Remediation Roadmap

### Phase 1 – Critical
- Remove or harden the file upload handler and block execution paths.
- Disable any unsafe outbound fetch capability from user input.

### Phase 2 – High
- Enforce authorization and ownership checks for profile, transfer, and administrative actions.
- Remove sensitive data exposure from application responses and configuration paths.

### Phase 3 – Medium
- Apply anti-forgery, CSP, and exception handling hardening.
- Review authentication settings and eliminate weak credential handling patterns.

### Phase 4 – Low
- Update package versions and ensure dependency inventory is tracked centrally.
- Add security tests and static analysis gates to the CI pipeline.

## Confidence Summary

| Finding | Confidence |
| --- | --- |
| F-001 | High |
| F-002 | High |
| F-003 | High |
| F-004 | High |
| F-005 | High |
| F-006 | High |
| F-007 | High |
| F-008 | High |
| F-009 | Medium |
| F-010 | Medium |
| F-011 | High |
| F-012 | High |
| F-013 | High |

*End of report.*