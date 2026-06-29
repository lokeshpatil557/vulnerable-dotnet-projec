# SECURITY ASSESSMENT REPORT

**Project:** OWASPDotNetLab

**Type:** ASP.NET Core MVC (net8.0)

**Repo path:** .

**Assessment type:** SAST — assessment only

**Assessment date:** 2026-06-29

**Reviewer role:** Senior Application Security Engineer (SAST)

---

## Executive Summary

- **Total findings:** 4
- **Critical:** 0
- **High:** 0
- **Medium:** 3
- **Low:** 1
- **Overall Risk Rating:** Medium

This assessment reviewed the codebase under OWASPDotNetLab (net8.0). The app demonstrates many secure defaults (cookie auth with secure flags, password hashing, CSP header, HSTS in non-dev), but several security issues were identified: an unauthenticated SSRF-like fetch endpoint guarded only by a hostname allow-list (potentially bypassable), incomplete upload hardening and serving assumptions, missing anti-forgery protection on some POST endpoints, and lack of login rate limiting. No evidence of SQL injection, insecure deserialization, or hard-coded secrets was observed in committed files.

---

## Risk Matrix

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 3 |
| Low | 1 |
| **Total** | **4** |

---

## Vulnerability Findings

F-001 — Server-Side Request Forgery (SSRF) — CWE-918 — OWASP A04 (2021: Insecure Design / SSRF)
- **Severity:** Medium
- **Affected File:** OWASPDotNetLab/Controllers/SSRFController.cs
- **Affected Method:** Fetch
- **Confidence:** Medium (75%)
- **Vulnerable Code Snippet:**

```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    if (string.IsNullOrWhiteSpace(url))
        return BadRequest("url is required");

    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
    {
        return BadRequest("Only http and https URLs are allowed");
    }

    var allowedHosts = _config["SSRF:AllowedHosts"].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    if (!allowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
    {
        return BadRequest("Host is not in the allowed list");
    }

    using var client = _http.CreateClient();
    var result = await client.GetStringAsync(uri);
    return Content(result, "text/plain");
}
```

- **File:Line evidence:** OWASPDotNetLab/Controllers/SSRFController.cs:26-45
- **Root Cause:** The endpoint performs an HTTP fetch using user-controlled input and relies solely on an application-level hostname allow-list (string comparison of `uri.Host`). This check can be bypassed in some scenarios (DNS rebinding, alternate host representations, IP literals, or if a permitted hostname resolves to internal addresses). The code does not perform DNS resolution checks, IP address validation, or egress network controls.
- **Exploitation scenario:** Attacker supplies a URL that resolves (via DNS) to an internal service (e.g., 169.254.x.x or 127.0.0.1) or uses an allowed host that is DNS-rebound to an internal IP. Example curl:

```
curl 'https://app.example.local/api/fetch?url=http://example.com/internal-api/admin'
```

- **Business Impact:** Potentially sensitive internal services (metadata, admin endpoints) may be exfiltrated or triggered by the app acting as a proxy.
- **Recommended Remediation:**
  - Restrict fetch functionality to authenticated, authorized users or remove it entirely.
  - Validate targets by resolving the hostname and ensure the resolved IP is not in private ranges (RFC1918, link-local, loopback, IPv6 equivalents).
  - Disallow IP-literal inputs or only accept a pre-approved list of fully-qualified, pinned endpoints (do not accept arbitrary hostnames from users).
  - Use an egress proxy / allowlist at the network level and limit HttpClient handlers (timeouts, disable redirects when appropriate).

---

F-002 — Insecure / Incomplete File Upload Handling — CWE-434 (Unrestricted Upload) / CWE-73 (Improper Neutralization of Special Elements)
- **Severity:** Medium
- **Affected File:** OWASPDotNetLab/Controllers/UploadController.cs
- **Affected Method:** Upload
- **Confidence:** Medium (70%)
- **Vulnerable Code Snippet:**

```csharp
[HttpPost("/upload")]
public IActionResult Upload(IFormFile file)
{
    if (file == null || file.Length == 0)
        return BadRequest("No file uploaded");

    var allowedExtensions = _config.GetSection("Upload:AllowedExtensions").GetChildren().Select(c => c.Value).ToArray();
    var maxSize = _config.GetValue<long>("Upload:MaxFileSizeBytes", 1048576);
    var extension = Path.GetExtension(file.FileName).ToLowerInvariant();

    if (!allowedExtensions.Contains(extension))
    {
        return BadRequest("File type is not allowed");
    }

    if (file.Length > maxSize)
    {
        return BadRequest("File exceeds size limit");
    }

    var uploads = Path.Combine(_env.ContentRootPath, "uploads");
    if (!Directory.Exists(uploads))
        Directory.CreateDirectory(uploads);

    var safeName = $"{Guid.NewGuid():N}{extension}";
    var fullPath = Path.Combine(uploads, safeName);

    using (var stream = new FileStream(fullPath, FileMode.Create))
    {
        file.CopyTo(stream);
    }

    return Ok(new
    {
        fileName = safeName,
        size = file.Length,
        url = "/uploads/" + safeName
    });
}
```

- **File:Line evidence:** OWASPDotNetLab/Controllers/UploadController.cs:27-64
- **Root Cause:** The controller performs extension and size checks but does not validate file content-type or file contents. Files are written to `ContentRootPath/uploads` while the app serves static files from `wwwroot` by default — this mismatch may lead to incorrect assumptions about how files are served. The allowed extensions list includes `.txt` which can contain HTML/JS and may be served with text/html if misconfigured. No antivirus/mime sniffing or content inspection is performed.
- **Exploitation scenario:** An attacker uploads a file with allowed extension containing malicious script; if the file is served as `text/html` by the webserver or placed into a served directory, stored XSS or script execution can occur.
- **Business Impact:** Stored XSS, information disclosure, or hosting of malicious content on the application's domain.
- **Recommended Remediation:**
  - Save uploads under `wwwroot/uploads` only if you intend them to be publicly served; otherwise keep them outside webroot and serve via controlled endpoints that set safe Content-Type headers.
  - Validate content by checking file signatures (magic bytes) and not just extensions.
  - Reject text-like extensions that can contain HTML/JS unless necessary, and scan uploads with antivirus/AV engine.
  - Ensure the webserver serves uploads with safe Content-Type and `Content-Disposition: attachment` when appropriate.

---

F-003 — Missing Anti-Forgery Protection on Some POST Endpoints — CWE-352 (CSRF)
- **Severity:** Medium
- **Affected Files / Methods:**
  - OWASPDotNetLab/Controllers/UploadController.cs: Upload (POST /upload) — no `[ValidateAntiForgeryToken]`
  - OWASPDotNetLab/Controllers/AuthController.cs: Login (POST) — no `[ValidateAntiForgeryToken]` on the form POST
- **Confidence:** High (90%)
- **Vulnerable Code Snippets / Evidence:**

Auth login POST: OWASPDotNetLab/Controllers/AuthController.cs:30-39

```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    var user = _users.Authenticate(username, password);
    if (user == null)
    {
        _logger.LogWarning("Failed login attempt for username {Username}", username);
        ModelState.AddModelError("", "Invalid credentials");
        return View();
    }
    ...
}
```

Upload POST: OWASPDotNetLab/Controllers/UploadController.cs:27-31 (see snippet above)

- **Root Cause:** Some state-changing endpoints accept POST requests but do not validate anti-forgery tokens. When cookie-based authentication is used, missing anti-forgery allows CSRF attacks that can make authenticated users perform unwanted actions (e.g., upload content, change state).
- **Exploitation scenario:** A victim authenticated to the site visits a malicious page that triggers a POST to `/upload` using the victim's browser; the upload will be performed with the victim's session cookie.
- **Business Impact:** CSRF can lead to unauthorized actions performed in the context of an authenticated user (data changes, uploads, fund transfers if present).
- **Recommended Remediation:**
  - Add `[ValidateAntiForgeryToken]` to all MVC POST actions that rely on cookie authentication and are reachable from browsers.
  - Include `@Html.AntiForgeryToken()` in corresponding form views and validate tokens server-side.

---

F-004 — Missing Login Rate Limiting / Brute-force Protections — CWE-307
- **Severity:** Low
- **Affected File:** OWASPDotNetLab/Controllers/AuthController.cs
- **Confidence:** High (90%)
- **Evidence:** Login POST accepts username/password, logs failed attempts, but there is no rate-limiting or account lockout logic. See OWASPDotNetLab/Controllers/AuthController.cs:30-39 and 33-38.
- **Root Cause:** No throttling, CAPTCHA, or incremental lockout is implemented on authentication failures.
- **Exploitation scenario:** An attacker can enumerate passwords via repeated login attempts from distributed IPs or a single host, potentially leading to account compromise where weak passwords exist.
- **Business Impact:** Increased chance of account takeover for users with weak passwords.
- **Recommended Remediation:**
  - Implement rate limiting (IP and account-based), account lockouts after configurable failed attempts, or progressive delays.
  - Consider using ASP.NET Core Identity's lockout features or an external WAF/rate-limiter.

---

## OWASP Top 10 Mapping

| OWASP Category | Findings |
|---|---|
| A01:2021 — Broken Access Control | Not observed (authorization attributes present on sensitive controllers) |
| A02:2021 — Cryptographic Failures | Not observed (password hashing used; secrets not in repo) |
| A03:2021 — Injection / XSS | Not observed in rendered views; encoding present. |
| A04:2021 — Insecure Design / SSRF | F-001 |
| A05:2021 — Security Misconfiguration | F-002 (upload serving assumptions) |
| A06:2021 — Vulnerable and Outdated Components | Low risk — dependencies appear up-to-date for this project (see dependency table) |
| A07:2021 — Identification and Authentication Failures | F-004 (missing rate-limiting) |
| A08:2021 — Software and Data Integrity Failures | Not observed |
| A09:2021 — Security Logging and Monitoring Failures | Not assessed (out of scope) |
| A10:2021 — Server-Side Request Forgery (SSRF) | F-001 |

---

## CWE Mapping

| CWE | Title | Findings |
|---|---|---|
| CWE-918 | Server-Side Request Forgery (SSRF) | F-001 |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | F-002 |
| CWE-352 | Cross-Site Request Forgery (CSRF) | F-003 |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | F-004 |

---

## Dependency Risk Assessment

| Package | Current Version | Risk | Recommendation |
|---|---|---|---|
| Microsoft.EntityFrameworkCore | 8.0.0 | Low | Keep updated to latest stable 8.x releases |
| Microsoft.EntityFrameworkCore.InMemory | 8.0.0 | Low | OK for tests/in-memory scenarios; do not use for production persistence |
| Microsoft.EntityFrameworkCore.SqlServer | 8.0.0 | Low | Keep updated |
| Microsoft.Data.SqlClient | 5.1.3 | Low | Version meets recommended minimum (>= 5.1.3). Keep updated. |

No committed Newtonsoft.Json or packages with known high-risk versions were found.

---

## Secure Coding Recommendations (Prioritized)

1. Remove or restrict the public fetch endpoint (`/api/fetch`) — require authentication and strict target validation. (Addresses F-001)
2. Validate DNS resolution and disallow private IPs for outbound fetches; enforce egress ACLs. (F-001)
3. Harden uploads: validate magic bytes, set safe Content-Type, store outside webroot or ensure `Content-Disposition: attachment`. (F-002)
4. Add `[ValidateAntiForgeryToken]` to all MVC POST routes that accept requests from browsers; include antiforgery tokens in forms. (F-003)
5. Implement rate limiting / account lockout on authentication endpoints (per-account and per-IP). (F-004)
6. Use a centralized configuration for allowed upload directories and ensure runtime path used for serving matches storage location.
7. Enable request-size limits and tighter request body limits for upload handlers.
8. Add content scanning (malware/AV) where possible for uploaded files.
9. Enforce strict CSP (already present) and verify it covers all asset sources.
10. Add monitoring/alerting on anomalous patterns: repeated failed logins, unusually large uploads, SSRF attempts.

---

## Priority Remediation Roadmap

- Phase 1 — Medium (Immediate)
  - Remove/require auth for `/api/fetch` or implement IP/DNS validation and egress controls.
  - Add anti-forgery protection to browser-accessible POST endpoints (Upload, Login forms).

- Phase 2 — High (within 30 days)
  - Harden upload handling (magic bytes, store outside webroot, set safe headers).
  - Add login rate-limiting / account lockout.

- Phase 3 — Medium (60–90 days)
  - Add content scanning for uploads and improve logging/alerts.
  - Review all endpoints for any remaining unsafe Content() usages or Html.Raw calls.

- Phase 4 — Low
  - Regular dependency updates and supply-chain checks; periodic SAST scans.

---

## Confidence Summary

| Finding | Confidence |
|---|---|
| F-001 SSRF | Medium (75%) |
| F-002 Upload handling | Medium (70%) |
| F-003 Missing CSRF tokens | High (90%) |
| F-004 Missing rate-limiting | High (90%) |

*End of report.*
# Security Assessment Report

- Project Name: OWASPDotNetLab
- Type: ASP.NET Core MVC
- Repo Path: d:\vulnerable-dotnet-projec
- Branch: Vulnerability_remediation_SB
- Assessment Type: SAST — assessment only
- Assessment Date: 2026-06-28
- Reviewer Role: Senior Application Security Engineer

## Executive Summary

The assessment identified 10 findings across authentication, authorization, injection, SSRF, file upload, insecure deserialization, and security misconfiguration. The most serious issues are remote and unauthenticated, including SQL injection, reflected and stored XSS, SSRF, unrestricted file upload, and exposure of hard-coded secrets through public endpoints. The application also stores user passwords in cleartext and permits privilege escalation through client-controlled role and balance fields. Overall risk is Critical.

## Risk Matrix

| Severity | Count |
| --- | ---: |
| Critical | 0 |
| High | 7 |
| Medium | 2 |
| Low | 1 |
| Total | 10 |

## Vulnerability Findings

### F-001 — SQL Injection in Product Search
- CWE ID: CWE-89
- OWASP Top 10 (2021): A03:2021 – Injection
- Severity: High
- Affected File: OWASPDotNetLab/Services/ProductService.cs:35-37; OWASPDotNetLab/Controllers/ProductController.cs:31-35
- Affected Method: ProductService.Search(string q), ProductController.Search(string q)
- Confidence: High (98%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Services/ProductService.cs:35-37
var sql = "SELECT * FROM Products WHERE Name LIKE '%" + q + "%'";
return _db.Products.FromSqlRaw(sql).ToList();
```

- Root Cause: User input is concatenated directly into a raw SQL query and executed through EF Core’s FromSqlRaw without parameterization.
- Exploitation Scenario: A remote attacker can request GET /api/search?q=' OR 1=1 -- and retrieve all products or bypass search filters.
- Business Impact: Data disclosure and possible tampering of product records; this undermines database integrity and trust.
- Recommended Remediation: Replace raw SQL with parameterized LINQ or stored procedures and ensure EF Core query parameters are used.

### F-002 — Reflected XSS in Greeting Endpoint
- CWE ID: CWE-79
- OWASP Top 10 (2021): A03:2021 – Injection
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/ProductController.cs:43-47
- Affected Method: ProductController.Greet(string name)
- Confidence: High (97%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/ProductController.cs:43-47
return Content("<h1>Hello " + name + "</h1>", "text/html");
```

- Root Cause: Request data is inserted into an HTML response with Content-Type text/html without encoding or sanitization.
- Exploitation Scenario: A browser can be directed to GET /api/greet?name=<script>alert(1)</script> to execute arbitrary JavaScript in the victim’s browser.
- Business Impact: Session theft, account compromise, and phishing-style attacks against authenticated users.
- Recommended Remediation: Encode output with HTML encoding and avoid returning user-controlled HTML content unless it is explicitly sanitized.

### F-003 — Stored XSS via Comment Rendering
- CWE ID: CWE-79
- OWASP Top 10 (2021): A03:2021 – Injection
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/CommentController.cs:31-39; OWASPDotNetLab/Views/Comments/Index.cshtml:31-34
- Affected Method: CommentController.Create(string author, string body), Comments view rendering
- Confidence: High (98%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/CommentController.cs:31-39
var c = new Comment { Author = author, Body = body };
_db.Comments.Add(c);
_db.SaveChanges();
```

```cshtml
<!-- OWASPDotNetLab/Views/Comments/Index.cshtml:31-34 -->
@* VULNERABILITY: CWE-79 / A03 - Stored XSS via @Html.Raw *@
@Html.Raw(c.Body)
```

- Root Cause: Comment content is persisted verbatim and later emitted with Html.Raw, which bypasses normal HTML encoding.
- Exploitation Scenario: An attacker submits a comment containing a script payload; any visitor to the comments page executes it.
- Business Impact: Stored XSS can be used to steal cookies, impersonate users, or deface the application.
- Recommended Remediation: Store sanitized content and render it with Html.Encode or a trusted HTML sanitizer.

### F-004 — Broken Access Control and IDOR in User Profile Endpoints
- CWE ID: CWE-639
- OWASP Top 10 (2021): A01:2021 – Broken Access Control
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/UserController.cs:31-53
- Affected Method: UserController.Profile(int id), UserController.GetUser(int id)
- Confidence: High (99%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/UserController.cs:31-53
[HttpGet("/api/profile/{id}")]
[Authorize]
public IActionResult Profile(int id)
{
    var user = _users.GetById(id);
    return Ok(user);
}

[HttpGet("/api/user/{id}")]
public IActionResult GetUser(int id)
{
    var user = _users.GetById(id);
    return Ok(user);
}
```

- Root Cause: The code trusts the caller-supplied id and never verifies that the current user is authorized to access the requested profile.
- Exploitation Scenario: An authenticated user can request GET /api/profile/2 to view another user’s profile; an anonymous user can request GET /api/user/1 to enumerate user records.
- Business Impact: Unauthorized access to sensitive personal information and privacy violations.
- Recommended Remediation: Enforce ownership checks, role-based authorization, and least-privilege access for every sensitive action.

### F-005 — Hard-Coded Secrets and Sensitive Configuration Exposure
- CWE ID: CWE-798 and CWE-200
- OWASP Top 10 (2021): A05:2021 – Security Misconfiguration / A02:2021 – Cryptographic Failures
- Severity: High
- Affected File: OWASPDotNetLab/Program.cs:13-14; OWASPDotNetLab/Controllers/VulnerabilityController.cs:17-18; OWASPDotNetLab/Controllers/AdminController.cs:41-44; OWASPDotNetLab/appsettings.json:8-26
- Affected Method: Program startup, VulnerabilityController.Secrets(), AdminController.Config()
- Confidence: High (99%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Program.cs:13-14
const string ApiKey = "SUPER_SECRET_API_KEY";
const string JwtSecret = "HARDCODED_JWT_SECRET";
```

```csharp
// OWASPDotNetLab/Controllers/AdminController.cs:41-44
return Ok(_config.AsEnumerable());
```

```json
// OWASPDotNetLab/appsettings.json:8-26
"AllowedHosts": "*",
"ConnectionStrings": { ... },
"ApiKeys": { ... },
"JwtSettings": { "Secret": "HARDCODED_JWT_SECRET_DO_NOT_USE_IN_PRODUCTION" }
```

- Root Cause: Secrets are embedded directly in source and configuration files, and the application exposes configuration contents through a public endpoint.
- Exploitation Scenario: An attacker can read the source tree, call GET /api/config, or call GET /api/secrets to recover credentials and signing secrets.
- Business Impact: Full account takeover, token forgery, and compromise of downstream systems.
- Recommended Remediation: Move secrets to a managed secret store, rotate exposed secrets, and remove public configuration endpoints.

### F-006 — Unrestricted File Upload and Public File Exposure
- CWE ID: CWE-434
- OWASP Top 10 (2021): A04:2021 – Insecure Design / A05:2021 – Security Misconfiguration
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/UploadController.cs:35-57
- Affected Method: UploadController.Upload(IFormFile file)
- Confidence: High (98%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/UploadController.cs:40-47
var uploads = Path.Combine(_env.WebRootPath, "uploads");
var fileName = Path.GetFileName(file.FileName);
var fullPath = Path.Combine(uploads, fileName);
using (var stream = new FileStream(fullPath, FileMode.Create))
{
    file.CopyTo(stream);
}
```

- Root Cause: The endpoint accepts any file type, any file size, and any file name, then writes the resulting file into the web root so it becomes publicly accessible.
- Exploitation Scenario: An attacker uploads a web shell or executable and accesses it via /uploads/filename to trigger execution or download content.
- Business Impact: Remote code execution risk, defacement, and hosting compromise.
- Recommended Remediation: Enforce allow-list validation for extensions and content types, set size limits, and store files outside the web root or under a non-executable location.

### F-007 — Server-Side Request Forgery (SSRF)
- CWE ID: CWE-918
- OWASP Top 10 (2021): A10:2021 – Server-Side Request Forgery
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/SSRFController.cs:27-39
- Affected Method: SSRFController.Fetch(string url)
- Confidence: High (97%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/SSRFController.cs:35-38
var client = _http.CreateClient();
var result = await client.GetStringAsync(url);
return Content(result, "text/plain");
```

- Root Cause: The application accepts a caller-controlled URL and performs a network request without scheme, host, or redirect restrictions.
- Exploitation Scenario: An attacker can request GET /api/fetch?url=http://localhost:5000/api/config or internal metadata endpoints from the server.
- Business Impact: Internal service enumeration, credential theft, and lateral movement from the application server.
- Recommended Remediation: Restrict outbound requests to an allow-list of domains and enforce http/https only with redirect protections.

### F-008 — Insecure Deserialization through TypeNameHandling.Auto
- CWE ID: CWE-502
- OWASP Top 10 (2021): A08:2021 – Software and Data Integrity Failures
- Severity: High
- Affected File: OWASPDotNetLab/Controllers/VulnerabilityController.cs:152-163
- Affected Method: VulnerabilityController.Deserialize([FromBody] object payload)
- Confidence: High (95%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Controllers/VulnerabilityController.cs:158-163
var settings = new JsonSerializerSettings
{
    TypeNameHandling = TypeNameHandling.Auto
};
var obj = JsonConvert.DeserializeObject(payload?.ToString() ?? "{}", settings);
```

- Root Cause: The endpoint deserializes untrusted JSON using type name metadata, which can lead to gadget-based exploitation depending on the object graph.
- Exploitation Scenario: An attacker submits crafted JSON with type metadata to instantiate unexpected object types during deserialization.
- Business Impact: Remote code execution or denial of service in the presence of exploitable types and libraries.
- Recommended Remediation: Disable type name handling entirely and deserialize only known DTOs with strict allow-lists.

### F-009 — Plaintext Password Storage and Authentication Bypass
- CWE ID: CWE-256 and CWE-307
- OWASP Top 10 (2021): A02:2021 – Cryptographic Failures / A07:2021 – Identification and Authentication Failures
- Severity: High
- Affected File: OWASPDotNetLab/Services/UserService.cs:27-29; OWASPDotNetLab/Data/DbSeeder.cs:20-25; OWASPDotNetLab/Controllers/AuthController.cs:46-97
- Affected Method: UserService.Authenticate(string username, string password), UserService.Create(User user), AuthController.Login(string username, string password), AuthController.Register([FromBody] User user)
- Confidence: High (99%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Services/UserService.cs:27-29
return _db.Users.FirstOrDefault(u => u.Username == username && u.Password == password);
```

```csharp
// OWASPDotNetLab/Data/DbSeeder.cs:20-25
new User { Id = 3, Username = "admin", Password = "admin123", ... }
```

- Root Cause: Passwords are compared and stored in cleartext, and the registration endpoint accepts arbitrary user objects without validation or field allow-lists.
- Exploitation Scenario: An attacker can authenticate as any seeded user, read plaintext passwords from the database seed, or register a privileged account by supplying role and balance fields.
- Business Impact: Full account compromise, privilege escalation, and data loss.
- Recommended Remediation: Use password hashing with Argon2, PBKDF2, or bcrypt and enforce DTO-based registration with validation.

### F-010 — Security Misconfiguration in Middleware and Cookie Settings
- CWE ID: CWE-16 and CWE-614
- OWASP Top 10 (2021): A05:2021 – Security Misconfiguration
- Severity: Medium
- Affected File: OWASPDotNetLab/Program.cs:31-52; OWASPDotNetLab/appsettings.json:8
- Affected Method: Application startup configuration
- Confidence: High (96%)
- Vulnerable Code Snippet:

```csharp
// OWASPDotNetLab/Program.cs:31-52
options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.SameAsRequest;

if (app.Environment.IsDevelopment() || true)
{
    app.UseDeveloperExceptionPage();
}
```

```json
// OWASPDotNetLab/appsettings.json:8
"AllowedHosts": "*"
```

- Root Cause: The application uses insecure cookie settings, enables developer exception pages in all environments, and relaxes host filtering configuration.
- Exploitation Scenario: An attacker can trigger exceptions to obtain stack traces or capture session cookies over non-HTTPS traffic.
- Business Impact: Information disclosure, session hijacking, and increased attack surface in production deployments.
- Recommended Remediation: Enable HTTPS-only cookie flags, configure HSTS and HTTPS redirection, and disable detailed exception pages outside Development.

## OWASP Top 10 Mapping

| OWASP Category | Findings |
| --- | --- |
| A01:2021 – Broken Access Control | F-004 |
| A02:2021 – Cryptographic Failures | F-005, F-009 |
| A03:2021 – Injection | F-001, F-002, F-003 |
| A04:2021 – Insecure Design | F-006 |
| A05:2021 – Security Misconfiguration | F-005, F-006, F-010 |
| A07:2021 – Identification and Authentication Failures | F-009 |
| A08:2021 – Software and Data Integrity Failures | F-008 |
| A10:2021 – Server-Side Request Forgery | F-007 |

## CWE Mapping

| CWE | Title | Findings |
| --- | --- | --- |
| CWE-16 | Configuration | F-010 |
| CWE-79 | Cross-Site Scripting | F-002, F-003 |
| CWE-89 | SQL Injection | F-001 |
| CWE-200 | Exposure of Sensitive Information | F-005 |
| CWE-256 | Plaintext Storage of a Password | F-009 |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | F-009 |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | F-006 |
| CWE-502 | Deserialization of Untrusted Data | F-008 |
| CWE-639 | Authorization Bypass Through User-Controlled Key | F-004 |
| CWE-614 | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | F-010 |
| CWE-798 | Use of Hard-coded Credentials | F-005 |
| CWE-918 | SSRF | F-007 |

## Dependency Risk Assessment

| Package | Current Version | Risk | Recommendation |
| --- | --- | --- | --- |
| Microsoft.EntityFrameworkCore | 8.0.0 | Low | Keep current, but review security advisories for the EF Core release train regularly. |
| Microsoft.EntityFrameworkCore.InMemory | 8.0.0 | Low | Acceptable for lab/demo use; avoid using it in production. |
| Microsoft.EntityFrameworkCore.SqlServer | 8.0.0 | Medium | Keep current, but ensure the transitive SqlClient dependency is updated. |
| Microsoft.Data.SqlClient | 5.1.1 (transitive) | High | Upgrade to 5.1.3 or newer because the project currently resolves an older vulnerable line. |
| Newtonsoft.Json | 13.0.3 | Medium | Keep current version, but do not use TypeNameHandling.Auto in any deserialization path. |
| Microsoft.NET.Sdk.Web | net8.0 | Medium | Continue to track runtime security patches and framework support lifecycle. |
| No packages.lock.json present | N/A | Low | Commit a lock file and enable reproducible restore. |

## Secure Coding Recommendations

1. Remove or isolate the intentionally insecure demo endpoints from production deployments.
2. Replace raw SQL and dynamic query construction with parameterized LINQ or stored procedures.
3. Encode all untrusted output in views and avoid Html.Raw for request-controlled content.
4. Enforce authorization on every controller action and verify ownership before returning user data.
5. Move secrets to a managed secret store and rotate all exposed credentials immediately.
6. Disable detailed exception pages outside Development and configure a generic error handler.
7. Enforce secure cookie flags, HSTS, and HTTPS redirection in production.
8. Implement strict allow-lists for file uploads with size and content-type validation.
9. Restrict outbound requests in the SSRF endpoint to approved hosts and schemes.
10. Disable TypeNameHandling and deserialize only explicitly known DTOs.
11. Replace plaintext password storage with password hashing and add rate limiting and account lockout.
12. Use DTOs and model validation to prevent mass-assignment and over-posting.
13. Add centralized logging and alerting for suspicious authentication and administrative events.
14. Establish central package management and commit packages.lock.json for deterministic builds.

## Priority Remediation Roadmap

### Phase 1 – Critical
- Disable or remove the public secret exposure endpoints and rotate all leaked credentials.
- Remove the unrestricted upload and SSRF paths from production until they are re-implemented with strict controls.
- Block raw SQL and deserialization paths that accept untrusted input.

### Phase 2 – High
- Enforce authorization and ownership checks on all user and admin actions.
- Replace plaintext authentication with hashed credentials and add lockout/rate limiting.
- Sanitize and encode all XSS-prone input and output paths.

### Phase 3 – Medium
- Configure secure middleware defaults, including HSTS and secure cookies.
- Restrict host filtering and remove permissive configuration such as AllowedHosts = *.
- Update transitive dependencies and commit package lock files.

### Phase 4 – Low
- Standardize logging and monitoring for suspicious activity.
- Add regression tests for auth, authorization, and input validation boundaries.
- Review the application’s security documentation and operational runbooks.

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
| F-009 | High |
| F-010 | High |

*End of report.*
