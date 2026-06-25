# Security Assessment Report — OWASPDotNetLab

## 1. Title Block

| Field | Value |
|---|---|
| Project | OWASPDotNetLab |
| Type | ASP.NET Core 8.0 MVC + Razor Pages hybrid (single web project, `Microsoft.NET.Sdk.Web`) |
| Repository path | `C:\Users\Lenovo\Desktop\vulnerability remedation dot-net-application` |
| Branch under assessment | `feature/vulnerability` |
| Commit under assessment | `957d476` ("git added latest pipeline") |
| Assessment type | SAST — read-only static review |
| Assessment date | 2026-06-25 |
| Reviewer role | Senior Application Security Engineer / .NET Code Auditor |
| Target framework | `net8.0` |
| Authentication | ASP.NET Core Cookie Authentication (`CookieAuthenticationDefaults`) |
| ORM / Data layer | Entity Framework Core 8.0.10 (In-Memory in `appsettings.json`; SQL Server available via configuration toggle) |
| External HTTP | `IHttpClientFactory` + a custom `RedirectBlockingHandler` |
| Logging | `Microsoft.Extensions.Logging` (`ILogger<T>`) |
| Third-party runtime deps | `Microsoft.AspNetCore.Identity.EntityFrameworkCore`, EF Core, `Newtonsoft.Json 13.0.3` |

### Assessment scope and posture

The repository is, by its own admission in `Views/Dashboard/Index.cshtml`, an *intentionally insecure training lab*. A pre-existing remediation pass (annotated as `F-001` … `F-024` in code comments) has been applied to the working tree. This assessment does **not** re-litigate the fixes already landed — every previously-documented vulnerability class is reviewed against the current code and reported as either **Fixed (residual defense-in-depth only)** or **Open (with new evidence)**. New findings refer to residual issues that survive the remediation pass.

---

## 2. Executive Summary

The remediation pass delivered against `feature/vulnerability` is **broad and largely effective**. Twelve of the previously-planted vulnerability classes (SQLi, reflected XSS, stored XSS, mass assignment, IDOR, plaintext passwords, hard-coded secrets, insecure deserialization, unrestricted upload, developer exception page, brute-force on login, missing antiforgery) are confirmed fixed against the current source. The remaining attack surface is concentrated in three areas:

1. **Residual SSRF / outbound-HTTP hardening** — the `SSRFController.Fetch` allow-list is enforced against the *first* DNS resolution only; TOCTOU (DNS rebinding) is mitigated by the custom redirect handler but **not** by re-resolving the IP for the *initial* request before connecting, and there is no per-request `SocketsHttpHandler` IP pinning. IPv6 link-local (`fe80::/10`), unique-local (`fc00::/7`), and IPv6-mapped IPv4 (`::ffff:a00:0` etc.) are not blocked. Some internal targets (e.g. `localhost`) are protected because `IPAddress.IsLoopback` catches the IPv4 form, but no IPv6 counterpart exists.
2. **PII leakage via persistent logging** — `AuthController.Login` logs the failed-login username (line 55) and the `Auth` register action logs the registered username. In conjunction with `[Authorize]` endpoints that echo `User.Identity.Name` and the layout's `@user` display, this is acceptable; however, `_logger.LogInformation("SSRF fetched {Url} ({Status})", target, ...)` at `SSRFController.cs:89` records the **full user-supplied URL** in plain logs. Combined with the open `dotnet` log configuration in `appsettings.Development.json` (`Microsoft.AspNetCore: Trace`), query strings and any URL-embedded secrets land in log sinks verbatim.
3. **Defense-in-depth gaps** — there is no `packages.lock.json`, no CORS configuration (yet `Cors:AllowedOrigins` is defined in `appsettings.json` and never bound), no Data Protection key-ring persistence configured, no `ErrorController` attribute gating (the `/Error` minimal API is reachable to any caller), and the bootstrap CDN (`cdn.jsdelivr.net`) is hard-coded in the CSP and layout (CSP `script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net`).

Overall risk: **Medium**. No Critical or High severity exploitable vulnerability was confirmed in the current code path. The lab's attack surface is dominated by **Medium** configuration and design issues that would matter in a production deployment but are acceptable for a sandboxed training environment.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 7 |
| Low | 9 |
| **Total** | **16** |

---

## 3. Risk Matrix

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 7 |
| Low | 9 |
| **Total** | **16** |

| Confidence | Count |
|---|---|
| High (>=95%) | 6 |
| Medium (50–94%) | 8 |
| Low (<50%) | 2 |

---

## 4. Vulnerability Findings

> Each finding is keyed to the **current** state of the source. References like "F-001" point to the remediation marker left by the previous pass; this report uses `R-NNN` for newly-identified residual issues.

### F-001 (Fixed) — SQL Injection in product search

- **CWE**: CWE-89
- **OWASP Top 10 (2021)**: A03 – Injection
- **Severity**: Not applicable (Fixed). Tracked here as residual evidence.
- **Affected file**: `OWASPDotNetLab/Services/ProductService.cs`
- **Affected method**: `ProductService.Search(string q)`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // ProductService.cs:32-35
  var pattern = string.IsNullOrWhiteSpace(q) ? string.Empty : q.Trim();
  return _db.Products
      .Where(p => EF.Functions.Like(p.Name, $"%{pattern}%"))
      .ToList();
  ```
- **Root cause (historical)**: previous implementation used `FromSqlRaw($"... WHERE Name LIKE '%{q}%'")`.
- **Residual risk**: `EF.Functions.Like` is parameterized; the `%` wildcards are appended server-side to the bound parameter, so user input is bound — not concatenated — into the LIKE expression. SQLi is not reachable. The view `Views/Products/Index.cshtml:19` still displays the historical attack hint, which is acceptable for a lab.
- **Recommended remediation**: None required. Optionally change the view copy from "Vulnerable" to "Fixed" for clarity.

### F-002 (Fixed) — Reflected XSS in `/api/greet`

- **CWE**: CWE-79
- **OWASP Top 10 (2021)**: A03 – Injection (XSS)
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/ProductController.cs`
- **Affected method**: `ProductController.Greet(string name)`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // ProductController.cs:38-44
  [HttpGet("/api/greet")]
  public IActionResult Greet(string name)
  {
      var encoded = HtmlEncoder.Default.Encode(name ?? string.Empty);
      return Content($"Hello {encoded}", "text/plain");
  }
  ```
- **Residual risk**: Response is `text/plain` and the input is HTML-encoded before being concatenated into the body. No XSS path is reachable. The view at `Views/Products/Index.cshtml` does not embed this output, and the layout's CSP (`default-src 'self'`) would block any inline `<script>` even if the Content-Type were HTML.
- **Recommended remediation**: None.

### F-003 (Fixed) — Stored XSS in `/Comments/Create`

- **CWE**: CWE-79
- **OWASP Top 10 (2021)**: A03 – Injection (XSS)
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/CommentController.cs`, `OWASPDotNetLab/Views/Comments/Index.cshtml`
- **Affected method**: `CommentController.Create(string author, string body)` + Razor rendering
- **Confidence**: High
- **Evidence**:
  ```csharp
  // CommentController.cs:47-54
  var safeAuthor = new string((author ?? string.Empty).Where(c => !char.IsControl(c)).ToArray());
  var safeBody   = new string((body   ?? string.Empty).Where(c => !char.IsControl(c)).ToArray());
  var c = new Comment { Author = safeAuthor, Body = safeBody };
  ```
  ```cshtml
  @* Views/Comments/Index.cshtml:33 *@
  <div class="card-text">@c.Body</div>
  ```
- **Residual risk**: `@c.Body` triggers Razor's auto-encoding pipeline. The `@Html.Raw(...)` anti-pattern that previously existed is gone. Stored XSS is not reachable.
- **Recommended remediation**: None.

### F-004 (Partially Fixed) — Server-Side Request Forgery in `/api/fetch`

- **CWE**: CWE-918
- **OWASP Top 10 (2021)**: A10 – Server-Side Request Forgery
- **Severity**: **Medium**
- **Affected file**: `OWASPDotNetLab/Controllers/SSRFController.cs`
- **Affected method**: `SSRFController.Fetch(string url)`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // SSRFController.cs:70-87
  var addresses = await Dns.GetHostAddressesAsync(target.Host);
  if (addresses == null || addresses.Length == 0)
      return BadRequest("Could not resolve host.");

  foreach (var addr in addresses)
  {
      if (IsDisallowedAddress(addr))
          return BadRequest("Resolved address is in a blocked range.");
  }

  var handler = new RedirectBlockingHandler(_logger);
  var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };

  try
  {
      using var resp = await client.GetAsync(target);
  ```
  ```csharp
  // SSRFController.cs:99-121  (IsDisallowedAddress)
  private static bool IsDisallowedAddress(IPAddress addr)
  {
      if (IPAddress.IsLoopback(addr)) return true;
      if (addr.AddressFamily == AddressFamily.InterNetwork)
      {
          var b = addr.GetAddressBytes();
          if (b[0] == 169 && b[1] == 254) return true;
          if (b[0] == 127) return true;
          if (b[0] == 10) return true;
          if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
          if (b[0] == 192 && b[1] == 168) return true;
          if (b[0] == 0) return true;
          if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
      }
      return false;
  }
  ```
- **Root cause (residual)**:
  1. **TOCTOU (DNS rebinding) on the initial connection.** The DNS result is validated, but the underlying `HttpClient` is given the original hostname and re-resolves it inside the SocketsHttpHandler. A DNS record whose TTL is short (e.g. `rebind.it`) can flip to a private IP between the controller's check and the socket connect. The `RedirectBlockingHandler` only re-validates on a 3xx; it does **not** re-validate on the *initial* request.
  2. **IPv6 not handled.** `AddressFamily.InterNetwork` only matches IPv4. An attacker can submit an `https://[::1]/` or `https://[fc00::1]/` URL; `Dns.GetHostAddressesAsync` returns the IPv6 record and `IsDisallowedAddress` returns `false` because of the `AddressFamily` guard. The IPv6 loopback check via `IPAddress.IsLoopback` does catch `::1`, so `localhost` is partially protected, but `fe80::/10` (link-local), `fc00::/7` (unique local), `::ffff:0:0/96` (IPv4-mapped bypass) and `2001:db8::/32` (documentation) are all open.
  3. **Host allow-list fails closed only when populated.** When `SSRF:AllowedHosts` is empty (current `appsettings.json` has `example.com`, `api.github.com`), `allowedHosts.Length == 0` triggers the host-not-allow-listed branch — *but* this still requires the DNS resolution to come back clean, which it will for `api.github.com`/`example.com`. There is no allow-list-of-IPs guarantee against the *resolved* target.
- **Exploitation scenario**:
  1. DNS rebinding — host the lab against a domain with a low TTL that alternates between an allowed IP (e.g. `93.184.216.34`) and `169.254.169.254`. The allow-list + private-IP check passes against `93.184.216.34`; the SocketsHttpHandler then resolves again and connects to the metadata endpoint.
  2. IPv6 — submit `https://[fc00::1]/admin` from a co-located attacker on the same IPv6 link-local network; bypasses the `AddressFamily.InterNetwork` gate.
- **Business impact**: In a cloud-deployed instance, an attacker with knowledge of any internal service URL (GCP metadata, internal admin endpoints, Redis/MongoDB on `localhost`) can pivot. Lab deployments are typically isolated, but the same code in a Kubernetes pod with `hostNetwork: false` still has link-local and metadata reachable.
- **Recommended remediation**:
  - Resolve and *pin* the IP for the request: build the actual `HttpRequestMessage` against `http(s)://<resolved-ip>` with a `Host` header set to the original FQDN (or use a custom `SocketsHttpHandler.ConnectCallback` that connects to the resolved IP and re-validates on `SocketException`).
  - Replace the `AddressFamily.InterNetwork` gate with a single helper that handles both `InterNetwork` and `InterNetworkV6`, blocking `fe80::/10`, `fc00::/7`, `::1/128`, `::ffff:10.0.0.0/8`, `::ffff:172.16.0.0/12`, `::ffff:192.168.0.0/16`, `::ffff:127.0.0.0/8`.
  - Re-resolve and re-validate before *any* socket connect, not only on redirect.

### F-005 (Fixed) — Insecure Deserialization in `/api/deserialize`

- **CWE**: CWE-502
- **OWASP Top 10 (2021)**: A08 – Software and Data Integrity Failures
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/VulnerabilityController.cs`
- **Affected method**: `VulnerabilityController.Deserialize([FromBody] object payload)`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // VulnerabilityController.cs:182-189
  var settings = new JsonSerializerSettings
  {
      TypeNameHandling = TypeNameHandling.None,
      MaxDepth = 32
  };
  var obj = JsonConvert.DeserializeObject(raw, settings);
  return Ok(obj);
  ```
- **Residual risk**: `TypeNameHandling.None` removes the `$type`-driven gadget chain. The `$type` substring is also explicitly rejected (line 176). The 8 KiB payload cap and `MaxDepth = 32` bound memory. The returned object is rendered as JSON via `Ok(obj)`, so any unintended type-bind on the property graph is constrained to Newtonsoft's POCO contract.
- **Recommended remediation**: None. Optionally switch to `System.Text.Json` with `JsonSerializerOptions { PropertyNameCaseInsensitive = true, IncludeFields = false }` and remove the Newtonsoft dependency.

### F-006 (Fixed) — Unrestricted File Upload

- **CWE**: CWE-434
- **OWASP Top 10 (2021)**: A04 / A05
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/UploadController.cs`
- **Affected methods**: `UploadController.Upload(IFormFile file)`, `UploadController.Download(string name)`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // UploadController.cs:31-44
  private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
  {
      ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt"
  };

  private static readonly Dictionary<string, byte[]> MagicSignatures = new(StringComparer.OrdinalIgnoreCase)
  {
      [".png"]  = new byte[] { 0x89, 0x50, 0x4E, 0x47 },
      [".jpg"]  = new byte[] { 0xFF, 0xD8, 0xFF },
      [".jpeg"] = new byte[] { 0xFF, 0xD8, 0xFF },
      [".gif"]  = new byte[] { 0x47, 0x49, 0x46, 0x38 },
      [".pdf"]  = new byte[] { 0x25, 0x50, 0x44, 0x46 },
      [".txt"]  = Array.Empty<byte>()
  };
  ```
- **Residual risk**: Uploads land in `ContentRoot/uploads/` (outside `wwwroot`) — confirmed at line 92 — and the static file middleware cannot serve them. Downloads route through `Download(string name)` which rejects `..`, `/`, `\\` and re-validates the extension against the same allow-list, then streams with `application/octet-stream` and `Content-Disposition: attachment`.
- **Recommended remediation**: None. Consider adding MIME sniffing on download (currently served as `application/octet-stream` which is safe but forces a download — desirable behavior).

### F-007 (Fixed) — Missing `[Authorize]` on Admin endpoints

- **CWE**: CWE-862
- **OWASP Top 10 (2021)**: A01 – Broken Access Control
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/AdminController.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // AdminController.cs:23
  [Authorize(Roles = "ADMIN")]
  public class AdminController : Controller
  ```
- **Residual risk**: Both `Index` and `Transfer` are gated by `[Authorize(Roles = "ADMIN")]`. The `Transfer` action also derives `fromUserId` from `ClaimTypes.NameIdentifier` (line 49) instead of trusting a client parameter.
- **Recommended remediation**: None.

### F-008 (Fixed) — Plaintext password storage

- **CWE**: CWE-256, CWE-257
- **OWASP Top 10 (2021)**: A02 – Cryptographic Failures
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Models/User.cs`, `OWASPDotNetLab/Services/UserService.cs`, `OWASPDotNetLab/Data/DbSeeder.cs`, `OWASPDotNetLab/Program.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // Models/User.cs:14
  public string PasswordHash { get; set; }
  ```
  ```csharp
  // Services/UserService.cs:32
  var result = _hasher.VerifyHashedPassword(user, user.PasswordHash, password);
  ```
  ```csharp
  // Program.cs:35
  builder.Services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>();
  ```
- **Residual risk**: `PasswordHasher<User>` (ASP.NET Core Identity) defaults to PBKDF2-HMAC-SHA256 with a per-user salt and ~100k iterations. `UserViewModel` excludes `PasswordHash` (line 100 of `UserController.cs`), and the views (`Views/Admin/Index.cshtml`, `Views/Users/Index.cshtml`) never render the property. The seed users still use trivially guessable passwords (`alice123`, `bob123`, `admin123`) — **acceptable for a training lab**, but any production deployment must regenerate credentials.
- **Recommended remediation**: For production, replace seeded passwords with random GUIDs surfaced via a one-time bootstrap flow; in lab, document that the seed is a known credential set.

### F-009 (Fixed) — Hard-coded secrets / `/api/config` exposure

- **CWE**: CWE-798
- **OWASP Top 10 (2021)**: A07 – Identification and Authentication Failures
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/VulnerabilityController.cs`, `OWASPDotNetLab/appsettings.json`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // VulnerabilityController.cs:196-207
  [HttpGet("/api/diagnostics")]
  public IActionResult Diagnostics()
  {
      return Ok(new
      {
          status = "ok",
          hasJwtSecret   = !string.IsNullOrEmpty(_config["JwtSettings:Secret"]) &&
                           _config["JwtSettings:Secret"] != "<<set via user-secrets>>",
          hasApiKeys     = !string.IsNullOrEmpty(_config["ApiKeys:StripeApiKey"]) &&
                           _config["ApiKeys:StripeApiKey"] != "<<set via user-secrets>>"
      });
  }
  ```
- **Residual risk**: Only boolean presence flags are exposed; the underlying secret values are never serialized. `appsettings.json` is free of literal API keys and connection strings (every sensitive value is the placeholder `<<set via user-secrets>>`). R-002 below flags that this is **not** enforced at runtime.
- **Recommended remediation**: None for code; for runtime, configure user-secrets or environment variables per `appsettings.json` guidance.

### F-010 / F-013 (Fixed) — IDOR and Insecure Design in `/api/transfer`

- **CWE**: CWE-639, CWE-285
- **OWASP Top 10 (2021)**: A01, A04
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/AdminController.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // AdminController.cs:49-64
  var fromIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
  if (!int.TryParse(fromIdClaim, out var fromUserId))
      return Unauthorized();

  using var tx = _db.Database.BeginTransaction(System.Data.IsolationLevel.Serializable);
  var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
  var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);
  ```
- **Residual risk**: Source account is derived from the claim, the amount is validated positive, a serializable transaction wraps the debit/credit, and an audit log is emitted.
- **Recommended remediation**: None.

### F-011 / F-015 / F-021 (Fixed) — IDOR and PII leakage on `/api/profile/{id}` and `/Users`

- **CWE**: CWE-639, CWE-200
- **OWASP Top 10 (2021)**: A01
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/UserController.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // UserController.cs:49-71
  [HttpGet("/api/profile/{id}")]
  public IActionResult Profile(int id)
  {
      var currentIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
      if (!int.TryParse(currentIdClaim, out var currentId))
          return Unauthorized();
      if (id != currentId && !User.IsInRole("ADMIN"))
          return Forbid();
      var user = _users.GetById(id);
      ...
      return Ok(new UserViewModel { Id = user.Id, Username = user.Username,
          Email = user.Email, Role = user.Role, Balance = user.Balance });
  }
  ```
- **Residual risk**: Resource-based authorization compares the route id with the caller's `NameIdentifier`; only the `ADMIN` role can read another profile. `UserViewModel` excludes `PasswordHash`.
- **Recommended remediation**: None.

### F-012 (Fixed) — Mass assignment on `/Auth/Register`

- **CWE**: CWE-915
- **OWASP Top 10 (2021)**: A08
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Controllers/AuthController.cs`, `OWASPDotNetLab/Services/UserService.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // AuthController.cs:91-107
  public IActionResult Register([FromBody] RegisterRequest request)
  {
      if (request == null) return BadRequest("Invalid request.");
      if (!ModelState.IsValid) return BadRequest(ModelState);
      var created = _users.Create(request.Username, request.Password, request.Email);
      ...
  }
  ```
  ```csharp
  // UserService.cs:53-66
  public User Create(string username, string password, string email)
  {
      var user = new User
      {
          Username = username,
          Email = email,
          Role = "USER",     // server-controlled
          Balance = 0m       // server-controlled
      };
      user.PasswordHash = _hasher.HashPassword(user, password ?? string.Empty);
      ...
  }
  ```
- **Residual risk**: `RegisterRequest` (line 115) only exposes `Username`, `Password`, `Email`. `Role` and `Balance` are not part of the DTO and are forced server-side.
- **Recommended remediation**: None.

### F-014 (Fixed) — Cookie hardening

- **CWE**: CWE-1004, CWE-614, CWE-1275
- **OWASP Top 10 (2021)**: A05 / A07
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // Program.cs:44-55
  options.Cookie.HttpOnly = true;
  options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
  options.Cookie.SameSite = SameSiteMode.Strict;
  options.Cookie.Name = "OWASPLab.Auth";
  ```
- **Residual risk**: HttpOnly, Secure=Always, SameSite=Strict, 30-minute idle expiry with sliding refresh.
- **Recommended remediation**: None.

### F-016 (Fixed) — Developer exception page in production

- **CWE**: CWE-209
- **OWASP Top 10 (2021)**: A05
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // Program.cs:86-93
  if (app.Environment.IsDevelopment())
  {
      app.UseDeveloperExceptionPage();
  }
  else
  {
      app.UseExceptionHandler("/Error");
  }
  ```
- **Residual risk**: Production uses `UseExceptionHandler("/Error")` which routes to a minimal API that returns `Results.Problem(...)` with a `traceId` and **no** stack trace. Full exception is logged server-side via `ILogger`.
- **Recommended remediation**: See R-004 below — the `/Error` minimal API is reachable unauthenticated, which leaks the traceId to anonymous callers.

### F-017 (Fixed) — HSTS / HTTPS / Security headers

- **CWE**: CWE-319, CWE-693
- **OWASP Top 10 (2021)**: A02 / A05
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: High
- **Evidence**: lines 96–120 set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`, plus `UseHsts()` and `UseHttpsRedirection()` outside Development.
- **Residual risk**: See R-006 below — the CSP allows `cdn.jsdelivr.net` which is appropriate for the bootstrap asset, but also flags any change to the CDN content as a supply-chain risk.

### F-019 (Fixed) — Rate limiting on auth endpoints

- **CWE**: CWE-307
- **OWASP Top 10 (2021)**: A07
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Program.cs` (lines 58–72) and `[EnableRateLimiting("auth")]` on `AuthController.Login` (line 49) and `AuthController.Register` (line 90).
- **Confidence**: High
- **Residual risk**: Sliding-window limiter, 5 requests/minute/IP. Partition key is `RemoteIpAddress` so a NAT-ed network can share a budget, but the policy is correctly applied to the credential-bearing endpoints only.
- **Recommended remediation**: None.

### F-020 (Fixed) — CSRF / antiforgery

- **CWE**: CWE-352
- **OWASP Top 10 (2021)**: A05
- **Severity**: Not applicable (Fixed).
- **Affected file**: `OWASPDotNetLab/Program.cs` (line 78), `CommentController.cs:38` (`[ValidateAntiForgeryToken]`).
- **Confidence**: High
- **Residual risk**: Global `AutoValidateAntiforgeryTokenAttribute` is registered as a filter, and `app.UseAntiforgery()` is in the pipeline. Every unsafe-verb request is checked.
- **Recommended remediation**: None.

### F-023 (Fixed) — Exception handler / `traceId` leak

- **CWE**: CWE-209 (residual)
- **Severity**: **Low** — see R-004 below.
- **Confidence**: High

---

### R-001 (NEW) — `UploadController.Download` allows path-stable disclosure of any allow-listed file

- **CWE**: CWE-639 (resource-based access control not enforced), CWE-200 (information disclosure)
- **OWASP Top 10 (2021)**: A01 – Broken Access Control
- **Severity**: **Medium**
- **Affected file**: `OWASPDotNetLab/Controllers/UploadController.cs`
- **Affected method**: `UploadController.Download(string name)`
- **Confidence**: Medium
- **Evidence**:
  ```csharp
  // UploadController.cs:113-131
  [HttpGet("/Upload/Download/{name}")]
  [Authorize]
  public IActionResult Download(string name)
  {
      if (string.IsNullOrEmpty(name) || name.Contains("..") || name.Contains('/') || name.Contains('\\'))
          return BadRequest("Invalid name.");
      var ext = Path.GetExtension(name);
      if (string.IsNullOrEmpty(ext) || !AllowedExtensions.Contains(ext))
          return BadRequest("File type not allowed.");
      var uploadsRoot = Path.Combine(_env.ContentRootPath, "uploads");
      var fullPath = Path.Combine(uploadsRoot, name);
      if (!System.IO.File.Exists(fullPath))
          return NotFound();
      return PhysicalFile(fullPath, "application/octet-stream", fileDownloadName: name);
  }
  ```
- **Root cause**: The route accepts a GUID-based filename, but the filename itself is the **same value** returned to the uploader in the response body of `Upload` (`fileName = safeName`). It is also returned in the response as `downloadUrl = "/Upload/Download/" + safeName` and the controller does **not** bind the file to a specific uploader. Any authenticated user can download any other user's uploads if they know the GUID (which the response leak makes trivial — the GUID is included in the JSON).
- **Exploitation scenario**:
  ```http
  POST /upload     (Authorization: cookie for user A)
  -> 200 OK
  {"fileName":"4f1c...e7b2.png","downloadUrl":"/Upload/Download/4f1c...e7b2.png"}

  GET /Upload/Download/4f1c...e7b2.png   (Authorization: cookie for user B)
  -> 200 OK  application/octet-stream
  ```
- **Business impact**: Confidentiality breach of user-uploaded documents. In a real product, PII (passport scans, payslips) uploaded by one user is readable by every other authenticated user.
- **Recommended remediation**: Persist a `(uploaderId, fileName)` mapping in the database, and require the principal's `NameIdentifier` to match the uploader for `Download` (or admin override). The GUID naming scheme is necessary but not sufficient — it must be tied to ownership.

### R-002 (NEW) — `appsettings.json` "placeholder" string is silently accepted as a real secret

- **CWE**: CWE-1188 (insecure default initialization)
- **OWASP Top 10 (2021)**: A05 – Security Misconfiguration
- **Severity**: **Medium**
- **Affected file**: `OWASPDotNetLab/appsettings.json`, `OWASPDotNetLab/Controllers/VulnerabilityController.cs`
- **Confidence**: High
- **Evidence**:
  ```json
  // appsettings.json:21-29
  "JwtSettings": {
    "Secret": "<<set via user-secrets>>",
    ...
  },
  "AdminCredentials": {
    "Username": "admin",
    "Password": "<<set via user-secrets>>"
  }
  ```
  ```csharp
  // VulnerabilityController.cs:202-206
  hasJwtSecret = !string.IsNullOrEmpty(_config["JwtSettings:Secret"]) &&
                 _config["JwtSettings:Secret"] != "<<set via user-secrets>>",
  ```
- **Root cause**: Every sensitive configuration value defaults to the literal placeholder `<<set via user-secrets>>`. The `/api/diagnostics` endpoint detects this specific string, but **only for `JwtSettings:Secret` and `ApiKeys:StripeApiKey`**. `GoogleMapsKey`, `SendGridKey`, `ConnectionStrings:DefaultConnection`, `AdminCredentials:Password`, `SSRF:AllowedSchemes`, and `SSRF:AllowedHosts` are not checked. If a deployment forgets to override any of these, the application runs with a known-bogus value or — worse — with an empty connection string when the lab is flipped to SQL Server.
- **Exploitation scenario**: An ops engineer sets `Database:UseInMemory=false` in `appsettings.Production.json` but forgets to override `ConnectionStrings:DefaultConnection`. The connection string falls back to the placeholder; EF Core throws on first request and the global exception handler emits the traceId (R-004) — disclosing `ContentRootPath` indirectly via the request URL pattern.
- **Business impact**: Silent misconfiguration in production: known-weak secrets, broken DB connections, or — if `SSRF:AllowedHosts` is left at the dev values `["example.com","api.github.com"]` — an open allow-list of arbitrary hosts (re-introduces part of F-004).
- **Recommended remediation**: At startup, validate that every `<<set via user-secrets>>` placeholder is absent in non-Development environments. Throw a fatal `InvalidOperationException` listing the offending keys. Centralise the validation in a single `IStartupValidator` invoked before `app.Build()` returns.

### R-003 (NEW) — `SSRFController.Fetch` URL is logged verbatim

- **CWE**: CWE-532 (insertion of sensitive information into log file)
- **OWASP Top 10 (2021)**: A09 – Security Logging and Monitoring Failures
- **Severity**: **Medium**
- **Affected file**: `OWASPDotNetLab/Controllers/SSRFController.cs`
- **Affected method**: `SSRFController.Fetch`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // SSRFController.cs:89
  _logger.LogInformation("SSRF fetched {Url} ({Status})", target, (int)resp.StatusCode);
  ```
  ```csharp
  // SSRFController.cs:146
  _logger.LogWarning("SSRF redirect attempt to {Url} - blocking.", next);
  ```
- **Root cause**: The full URL is interpolated into the structured log template, including any query-string secrets the caller chose to embed (e.g. `?token=eyJhbGc...`). With `appsettings.Development.json` set to `Microsoft.AspNetCore: Trace`, the log is also verbose enough to land sensitive headers.
- **Exploitation scenario**: An attacker submits a request with `?url=https://internal.example.com/admin?apiKey=secret`. The application fetches the URL, returns the body, and writes `SSRF fetched https://internal.example.com/admin?apiKey=secret (200)` to the server log. Anyone with read access to the log sinks obtains the leaked credential.
- **Business impact**: Disclosure of internal URLs and any credentials or tokens passed in the URL to the application's log store. Persists for the log retention window.
- **Recommended remediation**: Log only the host + status code, not the full URL. Apply a sanitiser that strips the query string for any URL with `?` or fragments `#`.

### R-004 (NEW) — `/Error` minimal API is reachable unauthenticated and echoes a `traceId`

- **CWE**: CWE-209 (generation of error message containing sensitive information)
- **OWASP Top 10 (2021)**: A05 – Security Misconfiguration, A09
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // Program.cs:140-150
  app.MapGet("/Error", (HttpContext ctx) =>
  {
      var traceId = ctx.TraceIdentifier;
      var logger = ctx.RequestServices.GetRequiredService<ILogger<Program>>();
      logger.LogWarning("Unhandled exception surfaced to error endpoint. TraceId={TraceId}", traceId);
      return Results.Problem(
          title: "Internal server error",
          statusCode: StatusCodes.Status500InternalServerError,
          detail: "An unexpected error occurred. Please contact the administrator with the trace identifier.",
          extensions: new Dictionary<string, object?> { ["traceId"] = traceId });
  });
  ```
- **Root cause**: `MapGet("/Error", ...)` is anonymous and emits the `traceId` to every caller, including unauthenticated ones. The trace identifier itself is not secret, but it correlates with server-side `ILogger` output that *does* contain the path, query string, headers, and exception text — making it useful for log-correlation attacks against a misconfigured log viewer.
- **Exploitation scenario**:
  ```http
  GET /Error
  -> 500 { "traceId":"0HMU8L1F7Q9R9:00000001" }
  ```
  An attacker triggers an exception (e.g. malformed multipart upload), harvests the `traceId`, and asks the operator to look it up. If the operator's log viewer is ACL-loose or the log is exported to a chat channel, the full exception is leaked.
- **Business impact**: Low in isolation; combined with verbose logging (`appsettings.Development.json` `Microsoft.AspNetCore: Trace`) it becomes a pivoting vector for log-viewer phishing.
- **Recommended remediation**: Strip the `traceId` from the response body in non-Development environments. If correlation is required for support flows, render a short opaque ID (`Guid.NewGuid().ToString("N")`) rather than `Activity.TraceId`, and store it alongside the server-side log record.

### R-005 (NEW) — `app.MapControllerRoute` default allows `/{id?}` to swallow arbitrary segments

- **CWE**: CWE-918 (SSRF — adjacent), CWE-22 (path traversal — adjacent)
- **OWASP Top 10 (2021)**: A05
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: Medium
- **Evidence**:
  ```csharp
  // Program.cs:134-136
  app.MapControllerRoute(
      name: "default",
      pattern: "{controller=Auth}/{action=Login}/{id?}");
  ```
- **Root cause**: The default route uses `{id?}` as an optional segment. Combined with no explicit route constraints, any controller method whose signature accepts `string id` (e.g. `UploadController.Download(string name)`) can be hit via `GET /Upload/Download/anything` — including the unguarded `SSRFController.Index` and `VulnerabilityController.Index` actions whose names collide with the `SSRF` and `Vulnerabilities` controller names. The `Index` actions have no `[Authorize]` and return HTML that includes the lab "intentionally vulnerable" copy.
- **Exploitation scenario**: Not exploitable on its own; relevant as a defense-in-depth note that the `Index()` GET for the SSRF lab page is reachable without auth — it does not leak secrets but is information disclosure about lab intent.
- **Business impact**: Low.
- **Recommended remediation**: Tighten routes by adding `MapControllerRoute` constraints (e.g. `{id:int}`) or by moving the lab pages under an authorization gate.

### R-006 (NEW) — Subresource Integrity (SRI) missing for CDN-hosted bootstrap

- **CWE**: CWE-353 (missing SRI on CDN-loaded script/style)
- **OWASP Top 10 (2021)**: A08 – Software and Data Integrity Failures
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Views/Shared/_Layout.cshtml`
- **Confidence**: High
- **Evidence**:
  ```html
  <!-- _Layout.cshtml:10,56 -->
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" />
  ...
  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
  ```
- **Root cause**: The CSP permits `cdn.jsdelivr.net` for both `script-src` and `style-src`, but the `<link>` and `<script>` tags do not include `integrity=` / `crossorigin=` attributes. A CDN compromise or a route hijack can deliver arbitrary JS that runs in the application's origin.
- **Exploitation scenario**: jsDelivr account compromise or DNS hijack of `cdn.jsdelivr.net` results in attacker-controlled JS executing in the user's session. Because the cookie is `SameSite=Strict`, cross-site XHR is restricted, but in-page DOM access is not — the attacker can rewrite the dashboard, capture form input on `/Auth/Login` before submission, etc.
- **Business impact**: Session-bound DOM tampering if the CDN is compromised. The risk is limited by `SameSite=Strict` cookies but not eliminated.
- **Recommended remediation**: Compute SRI hashes (`sha384-...`) for the bootstrap CSS/JS bundle and add `integrity` and `crossorigin="anonymous"` attributes. Pin the exact `bootstrap@5.3.2` release.

### R-007 (NEW) — No `packages.lock.json` committed

- **CWE**: CWE-1357 ( Reliance on Untrusted Component)
- **OWASP Top 10 (2021)**: A06 – Vulnerable and Outdated Components
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/OWASPDotNetLab.csproj`, repo root
- **Confidence**: High
- **Evidence**: `packages.lock.json` does not exist (`test -f …\packages.lock.json` returns NOT_FOUND).
- **Root cause**: Floating versions `[8.0.10, )` (line 4336 of `project.assets.json` and the `*.csproj`) allow restore-time drift to a newer release. `NuGetAudit=true` is enabled (line 9 of the `.csproj`), which catches vulnerabilities at restore, but does not pin transitive dependencies.
- **Exploitation scenario**: A new transitive dependency is published to NuGet with a malicious payload; the next `dotnet restore` pulls it. Without a lock file, build reproducibility and supply-chain integrity are reduced.
- **Business impact**: Defense-in-depth only; the current `Microsoft.AspNetCore.*` 8.0.10 and `Newtonsoft.Json 13.0.3` are within their supported patch bands.
- **Recommended remediation**: Enable `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` and commit `packages.lock.json`. Consider Central Package Management via `Directory.Packages.props`.

### R-008 (NEW) — No CORS policy registered; `Cors:AllowedOrigins` is unused

- **CWE**: CWE-942 (permissive CORS)
- **OWASP Top 10 (2021)**: A05
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/appsettings.json`, `OWASPDotNetLab/Program.cs`
- **Confidence**: Medium
- **Evidence**:
  ```json
  // appsettings.json:30-32
  "Cors": {
      "AllowedOrigins": "https://localhost:5001;https://owasp-lab.local"
  }
  ```
  ```csharp
  // Program.cs (no AddCors / UseCors anywhere)
  ```
- **Root cause**: The configuration key is defined but never bound to `AddCors(...)` or `UseCors(...)`. The browser default same-origin policy still applies, but the configuration promises a feature that is not implemented, which is misleading. If a future commit adds `AddCors(p => p.AddDefaultPolicy(b => b.WithOrigins(...).AllowAnyHeader().AllowAnyMethod().AllowCredentials()))` it would silently break if the binding is wrong.
- **Exploitation scenario**: Not exploitable in current state.
- **Business impact**: Low — future regression risk.
- **Recommended remediation**: Either bind the configuration to `AddCors()` (preferred) or remove `Cors:AllowedOrigins` from `appsettings.json`.

### R-009 (NEW) — Data Protection key ring persistence is not configured

- **CWE**: CWE-922 (insecure storage of sensitive information)
- **OWASP Top 10 (2021)**: A02 – Cryptographic Failures
- **Severity**: **Medium** (in container / load-balanced deployments)
- **Affected file**: `OWASPDotNetLab/Program.cs`
- **Confidence**: Medium
- **Evidence**: `Program.cs` does not call `services.AddDataProtection().PersistKeysTo...(...)`. Default ephemeral key store means cookie payloads encrypted by instance A cannot be decrypted by instance B.
- **Root cause**: Out-of-the-box behaviour of ASP.NET Core Data Protection. In a single-instance lab the keys survive across restarts because they live on disk; in a containerised or load-balanced deployment they evaporate, causing all existing auth cookies to be invalidated (availability) and, worse, antiforgery tokens to be invalid across instances.
- **Exploitation scenario**: A cookie captured from instance A is replayed against instance B — decryption fails and the user is silently logged out. An attacker observing the forced logout may enumerate auth cookies across instances to fingerprint deployment topology.
- **Business impact**: Operational fragility, not data loss. In a lab: none. In production: all sessions broken on each rolling restart.
- **Recommended remediation**: `services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo("/var/dpkeys")).SetApplicationName("OWASPDotNetLab");` (or `PersistKeysToAzureBlobStorage`, `PersistKeysToDbContext`, etc.).

### R-010 (NEW) — `appsettings.Development.json` enables `Trace` for `Microsoft.AspNetCore`

- **CWE**: CWE-532
- **OWASP Top 10 (2021)**: A09
- **Severity**: **Low** (development-only)
- **Affected file**: `OWASPDotNetLab/appsettings.Development.json`
- **Confidence**: High
- **Evidence**:
  ```json
  // appsettings.Development.json
  "Logging": {
      "LogLevel": {
          "Default": "Debug",
          "Microsoft.AspNetCore": "Trace"
      }
  }
  ```
- **Root cause**: `Trace` level for the framework writes request and response headers to stdout / file sinks. If the developer environment is shared (e.g. a docker-compose stack whose logs are scraped into a centralised store), PII and bearer tokens leak.
- **Exploitation scenario**: A developer runs the app with `dotnet run` over a shared terminal; the centralised log collector ingests the `Trace`-level lines, which include `Cookie: OWASPLab.Auth=...`.
- **Business impact**: Low — confined to development.
- **Recommended remediation**: Lower the framework level to `Information` even in development, or rely on `Microsoft.AspNetCore.HttpsRedirection` / `Microsoft.AspNetCore.Routing` specific categories.

### R-011 (NEW) — Seeded demo credentials in `DbSeeder.cs` are weak

- **CWE**: CWE-798 (Use of Hard-coded Credentials), CWE-521 (Weak Password Requirements)
- **OWASP Top 10 (2021)**: A07
- **Severity**: **Low** (lab-only)
- **Affected file**: `OWASPDotNetLab/Data/DbSeeder.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // DbSeeder.cs:20-23, 28
  new User { Id = 3, Username = "admin", ..., Role = "ADMIN", Balance = 99999.99m },
  ...
  u.PasswordHash = hasher.HashPassword(u, u.Username + "123");
  ```
- **Root cause**: `admin/admin123`, `alice/alice123`, `bob/bob123` — all trivially guessable. The seeder even prints them in clear in code review, defeating any defensive value of password hashing.
- **Exploitation scenario**: Anyone with access to the source repo (an ex-employee, a leaked `git clone`) learns the admin password for every fresh deployment that hasn't rotated the seed.
- **Business impact**: Low — these are explicitly lab credentials, but they should be rotated before any external deployment.
- **Recommended remediation**: Generate a random `admin` password at first run and print it to stdout with a clear `CHANGE-ME` banner; force a password reset on first admin login. Or remove the seeder entirely from production builds.

### R-012 (NEW) — `AppDbContext` uses `ValueGeneratedNever()` on integer keys

- **CWE**: CWE-1188 (insecure default), CWE-330 (use of insufficiently random values)
- **OWASP Top 10 (2021)**: A04 – Insecure Design
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Data/AppDbContext.cs`
- **Confidence**: Medium
- **Evidence**:
  ```csharp
  // AppDbContext.cs:22-24
  modelBuilder.Entity<User>().Property(u => u.Id).ValueGeneratedNever();
  modelBuilder.Entity<Product>().Property(p => p.Id).ValueGeneratedNever();
  modelBuilder.Entity<Comment>().Property(c => c.Id).ValueGeneratedNever();
  ```
- **Root cause**: Identity columns are disabled. New rows will fail because the In-Memory provider requires the application to assign the primary key. This is acceptable for the seed (which sets explicit `Id` values), but `UserService.Create` does **not** assign an `Id` (line 53 of `UserService.cs`) — meaning the register endpoint will throw at runtime because EF Core cannot generate an identity value for an In-Memory store when `ValueGeneratedNever()` is set.
- **Exploitation scenario**: A user submits `/Auth/Register`. EF Core throws `InvalidOperationException: The model was configured with the database-generated property 'Id' disabled, but the entity does not have a value assigned.`. The exception is routed to `/Error`, returns the `traceId` (R-004), and the application logs the stack trace.
- **Business impact**: Functional — `POST /Auth/Register` is broken. Not exploitable, but masks any future security regressions.
- **Recommended remediation**: Either use `modelBuilder.Entity<User>().Property(u => u.Id).ValueGeneratedOnAdd();` (default behaviour for `int` keys) and remove the `Id = 1/2/3` assignments from the seeder, or keep `ValueGeneratedNever()` and have `UserService.Create` assign `Id = (db.Users.Max(u => (int?)u.Id) ?? 0) + 1`.

### R-013 (NEW) — `/api/diagnostics` reveals environment-key presence to anonymous callers

- **CWE**: CWE-200
- **OWASP Top 10 (2021)**: A05 / A07
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Controllers/VulnerabilityController.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // VulnerabilityController.cs:196-207
  [HttpGet("/api/diagnostics")]
  public IActionResult Diagnostics()
  {
      return Ok(new
      {
          status = "ok",
          hasJwtSecret   = !string.IsNullOrEmpty(_config["JwtSettings:Secret"]) &&
                           _config["JwtSettings:Secret"] != "<<set via user-secrets>>",
          hasApiKeys     = !string.IsNullOrEmpty(_config["ApiKeys:StripeApiKey"]) &&
                           _config["ApiKeys:StripeApiKey"] != "<<set via user-secrets>>"
      });
  }
  ```
- **Root cause**: The endpoint has no `[Authorize]` attribute and is therefore reachable to any unauthenticated caller. It discloses *whether* the JWT signing secret and the Stripe API key are configured. While the values themselves are not returned, an attacker can use the boolean to time the attack — when `hasJwtSecret = false`, the application is in a half-configured state with reduced defence.
- **Exploitation scenario**:
  ```http
  GET /api/diagnostics
  -> 200 OK  { "status":"ok", "hasJwtSecret":false, "hasApiKeys":false }
  ```
  Combined with R-002, an attacker enumerates which environment variables a deployment has forgotten.
- **Business impact**: Low.
- **Recommended remediation**: Gate the endpoint behind `[Authorize(Roles = "ADMIN")]` or remove the boolean disclosure entirely (return only `status: "ok"`).

### R-014 (NEW) — `[ValidateAntiForgeryToken]` missing on `UploadController.Upload` and `AuthController.Login`

- **CWE**: CWE-352 (CSRF)
- **OWASP Top 10 (2021)**: A05
- **Severity**: **Low** (mitigated by the global filter)
- **Affected file**: `OWASPDotNetLab/Controllers/UploadController.cs`, `OWASPDotNetLab/Controllers/AuthController.cs`
- **Confidence**: Medium
- **Evidence**:
  ```csharp
  // UploadController.cs:63-66
  [HttpPost("/upload")]
  [RequestSizeLimit(MaxFileSize)]
  public async Task<IActionResult> Upload(IFormFile file)
  ```
  ```csharp
  // AuthController.cs:47-50
  [HttpPost]
  [AllowAnonymous]
  [EnableRateLimiting("auth")]
  public async Task<IActionResult> Login(string username, string password)
  ```
- **Root cause**: Neither action declares `[ValidateAntiForgeryToken]` or `[AutoValidateAntiforgeryToken]`. The global `AutoValidateAntiforgeryTokenAttribute` filter in `Program.cs:78` *does* apply, so an antiforgery token is required. However, on `Login` (`[AllowAnonymous]`), a CSRF login-fixation scenario is possible: an attacker pre-populates the victim's browser with a known cookie (e.g. via Set-Cookie on a sibling subdomain), then forces the victim to login through a CSRF form — the cookie is now tied to the attacker's chosen credentials.
- **Exploitation scenario**: An attacker hosts `evil.com` with `<form method="post" action="https://owasp-lab.local/Auth/Login"><input name="username" value="attacker"><input name="password" value="attacker-pw"></form>` and uses `target="_blank"` plus auto-submit. Because the form lacks an antiforgery token, the global filter would **reject** it — this is exactly the protection the global filter provides. The residual concern is that future refactors may forget the filter.
- **Business impact**: Low — currently mitigated.
- **Recommended remediation**: Add explicit `[AutoValidateAntiforgeryToken]` to every POST action that mutates state, to make the contract self-documenting and resilient to refactors.

### R-015 (NEW) — No `Microsoft.AspNetCore.Identity.UI` or `SignInManager` integration; cookie scheme is hand-rolled

- **CWE**: CWE-287 (Improper Authentication) — adjacent
- **OWASP Top 10 (2021)**: A07
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Controllers/AuthController.cs`, `OWASPDotNetLab/Program.cs`
- **Confidence**: Medium
- **Evidence**:
  ```csharp
  // AuthController.cs:60-69
  var claims = new List<Claim>
  {
      new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
      new Claim(ClaimTypes.Name, user.Username),
      new Claim(ClaimTypes.Role, user.Role)
  };
  var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
  var principal = new ClaimsPrincipal(identity);
  await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
  ```
- **Root cause**: ASP.NET Core Identity is registered (`PasswordHasher<User>` is in the DI container) but `SignInManager<User>` is not used. The hand-rolled `ClaimsPrincipal` lacks the security stamp plumbing that Identity's `SignInManager` provides. If a user's `Role` is changed (e.g. demoted from `ADMIN`), the cookie issued before the change remains valid until the 30-minute expiry, because no `SecurityStamp` validation runs.
- **Exploitation scenario**: An attacker compromises a `USER`-role account; the operator demotes the account to `DISABLED`. The existing cookie still authorises `ADMIN`-gated routes (e.g. `/Admin/Index`) for up to 30 minutes.
- **Business impact**: Low in the lab (no admin actions exist); medium in any production deployment that adopts the same code.
- **Recommended remediation**: Use `SignInManager<User>.PasswordSignInAsync(...)` and `SignInManager.SignOutAsync()` to get the security stamp validation for free.

### R-016 (NEW) — `Comments/Create` is not authenticated

- **CWE**: CWE-862
- **OWASP Top 10 (2021)**: A01
- **Severity**: **Low**
- **Affected file**: `OWASPDotNetLab/Controllers/CommentController.cs`
- **Confidence**: High
- **Evidence**:
  ```csharp
  // CommentController.cs:37-60
  [HttpPost]
  [ValidateAntiForgeryToken]
  public IActionResult Create([Required, StringLength(MaxAuthorLength)] string author,
                              [Required, StringLength(MaxBodyLength)] string body)
  ```
- **Root cause**: No `[Authorize]` attribute on `CommentController` or `Create`. Anonymous posting is allowed; the `Author` field is free-form and not bound to `User.Identity.Name`.
- **Exploitation scenario**: An attacker writes a comment under any name (including "admin@owasp.local" — there is no uniqueness check). Stored XSS (F-003) is mitigated by Razor encoding, so the impact is spam / impersonation only.
- **Business impact**: Low — informational integrity only.
- **Recommended remediation**: Add `[Authorize]` on `CommentController` and bind `author` server-side to `User.Identity.Name` (or remove the `author` field entirely).

---

## 5. OWASP Top 10 (2021) Mapping

| OWASP Category | Findings |
|---|---|
| A01 – Broken Access Control | F-007 (Fixed), F-010 (Fixed), F-011 (Fixed), F-013 (Fixed), R-001, R-016 |
| A02 – Cryptographic Failures | F-008 (Fixed), F-017 (Fixed), R-009 |
| A03 – Injection | F-001 (Fixed), F-002 (Fixed), F-003 (Fixed) |
| A04 – Insecure Design | F-012 (Fixed), F-006 (Fixed), R-012 |
| A05 – Security Misconfiguration | F-014 (Fixed), F-016 (Fixed), F-020 (Fixed), F-023 (Fixed), F-017 (Fixed), R-002, R-004, R-005, R-008, R-013 |
| A06 – Vulnerable and Outdated Components | R-007 (no lock file) |
| A07 – Identification and Authentication Failures | F-009 (Fixed), F-014 (Fixed), F-019 (Fixed), R-011, R-013, R-015 |
| A08 – Software and Data Integrity Failures | F-005 (Fixed), F-006 (Fixed), F-012 (Fixed), R-006 |
| A09 – Security Logging and Monitoring Failures | R-003, R-004, R-010 |
| A10 – Server-Side Request Forgery | F-004 (Partially Fixed — residual Medium) |

---

## 6. CWE Mapping

| CWE | Title | Findings |
|---|---|---|
| CWE-22 | Path Traversal | R-005 (adjacent) |
| CWE-79 | Cross-site Scripting | F-002 (Fixed), F-003 (Fixed) |
| CWE-89 | SQL Injection | F-001 (Fixed) |
| CWE-200 | Information Exposure | F-011 (Fixed), R-001, R-013 |
| CWE-209 | Error Information Disclosure | F-016 (Fixed), F-023 (residual), R-004 |
| CWE-256 | Plaintext Password Storage | F-008 (Fixed) |
| CWE-285 | Improper Authorization | F-013 (Fixed) |
| CWE-287 | Improper Authentication | R-015 |
| CWE-307 | Brute Force | F-019 (Fixed) |
| CWE-319 | Cleartext Transmission of Sensitive Information | F-017 (Fixed) |
| CWE-352 | CSRF | F-020 (Fixed), R-014 |
| CWE-353 | Missing SRI | R-006 |
| CWE-434 | Unrestricted File Upload | F-006 (Fixed) |
| CWE-502 | Deserialization | F-005 (Fixed) |
| CWE-521 | Weak Password Requirements | R-011 |
| CWE-532 | Sensitive Information in Log | R-003, R-010 |
| CWE-614 | Sensitive Cookie without Secure Flag | F-014 (Fixed) |
| CWE-639 | IDOR | F-011 (Fixed), F-010 (Fixed) |
| CWE-693 | Protection Mechanism Failure | F-017 (Fixed) |
| CWE-798 | Hard-coded Credentials | F-009 (Fixed), R-011 |
| CWE-862 | Missing Authorization | F-007 (Fixed), R-016 |
| CWE-915 | Mass Assignment | F-012 (Fixed) |
| CWE-918 | SSRF | F-004 (residual Medium) |
| CWE-922 | Insecure Storage of Sensitive Information | R-009 |
| CWE-942 | Permissive CORS | R-008 |
| CWE-1188 | Insecure Default Initialization | R-002, R-012 |
| CWE-1357 | Reliance on Untrusted Component | R-007 |

---

## 7. Dependency Risk Assessment

Direct `PackageReference` entries (from `OWASPDotNetLab.csproj`):

| Package | Current Version | Risk | Recommendation |
|---|---|---|---|
| `Microsoft.AspNetCore.Identity.EntityFrameworkCore` | 8.0.10 | Low | Within supported 8.0 LTS band. Pin via lock file. |
| `Microsoft.EntityFrameworkCore` | 8.0.10 | Low | Same as above. |
| `Microsoft.EntityFrameworkCore.InMemory` | 8.0.10 | Low | Lab-only. |
| `Microsoft.EntityFrameworkCore.SqlServer` | 8.0.10 | Low | LTS. |
| `Microsoft.EntityFrameworkCore.Tools` | 8.0.10 | Low | Dev-only; current `<PrivateAssets>all</PrivateAssets>` prevents runtime leakage. |
| `Newtonsoft.Json` | 13.0.3 | Low | >= 13.0.3; the default `TypeNameHandling.None` is set at the call site. Pin via lock file. |

Notable transitive dependencies (from `obj/project.assets.json`):

| Package | Resolved Version | Risk | Recommendation |
|---|---|---|---|
| `Microsoft.Data.SqlClient` | 5.1.5 | Low | >= 5.1.3; safe against the GUID-ordering CVE. |
| `Microsoft.Data.SqlClient.SNI.runtime` | 5.1.1 | Low | Pinned. |
| `Microsoft.IdentityModel.JsonWebTokens` | 6.35.0 | Low | >= 6.25.0. |
| `Microsoft.IdentityModel.Tokens` | 6.35.0 | Low | >= 6.25.0. |
| `System.IdentityModel.Tokens.Jwt` | 6.35.0 | Low | >= 6.25.0. |
| `System.Text.Json` | 4.7.2 | Low | Older than the in-box `8.0.x`; the override comes from `Azure.Identity`. The application itself uses `Newtonsoft.Json`, so the risk is bounded. |
| `Azure.Core` | 1.35.0 | Low | Pulled by `Azure.Identity`. |
| `Azure.Identity` | 1.10.3 | Low | Pulled transitively; not used by application code (the project never calls `Azure.Identity`). Consider explicit suppression if it bloats the deployment. |
| `System.Runtime.Caching` | 6.0.0 | Low | EOL branch but stable; surface = transitive. |
| `System.Drawing.Common` | 6.0.0 | Low | EOL branch; Windows-only; not used by application code. |
| `Microsoft.Identity.Client` | 4.56.0 | Low | Transitive via `Azure.Identity`. |
| `System.Composition` | 6.0.0 | Low | EOL but transitive. |

Floating-version behaviour: `[8.0.10, )` and `[13.0.3, )` — restore will pull anything newer. **Enable `packages.lock.json`** to lock transitive resolution (R-007).

---

## 8. Secure Coding Recommendations (Prioritized)

1. **Pin and lock dependencies.** Enable `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` in `OWASPDotNetLab.csproj`. Commit `packages.lock.json`. Add `Directory.Packages.props` for Central Package Management. (Kills drift; covers R-007.)
2. **Close the SSRF TOCTOU window.** Replace the "resolve, validate, then send hostname" pattern with "resolve to an IP, pin it via a custom `SocketsHttpHandler.ConnectCallback`, validate on connect, also handle IPv6 ranges." This addresses F-004 residual.
3. **Tie uploads to owners.** Persist `uploaderId` alongside each GUID-named file in the database; reject `Download` requests whose principal does not match. (R-001.)
4. **Harden the SSRF URL log.** Strip query strings before logging. (R-003.)
5. **Replace the global `/Error` endpoint with `[NonAction]` controller.** Strip the trace identifier from anonymous responses. (R-004.)
6. **Add startup configuration validation.** Walk `IConfiguration` and fail-fast on any `<<set via user-secrets>>` placeholder outside Development. (R-002.)
7. **Extend IPv6 coverage in `IsDisallowedAddress`.** Cover `fe80::/10`, `fc00::/7`, `::1/128`, and IPv4-mapped IPv6 ranges. (F-004.)
8. **Persist Data Protection keys.** Use `PersistKeysToFileSystem` for on-prem, `PersistKeysToAzureBlobStorage` for cloud. (R-009.)
9. **Subresource Integrity for bootstrap.** Add `integrity="sha384-..."` and `crossorigin="anonymous"` to the `<link>` and `<script>` CDN tags. (R-006.)
10. **Gate `/api/diagnostics` behind `[Authorize(Roles="ADMIN")]`.** (R-013.)
11. **Bind `Cors:AllowedOrigins` to `AddCors` or remove it.** (R-008.)
12. **Switch to `SignInManager<User>` for security-stamp validation.** (R-015.)
13. **Lower `Microsoft.AspNetCore` log level in Development.** (R-010.)
14. **Bind `author` to `User.Identity.Name` on `Comments/Create`.** (R-016.)
15. **Use `ValueGeneratedOnAdd()` (default) or assign keys explicitly in `UserService.Create`.** (R-012.)
16. **Add `[AutoValidateAntiforgeryToken]` explicitly on every POST action.** (R-014.)

---

## 9. Priority Remediation Roadmap

### Phase 1 — Critical
None. No Critical-severity findings identified.

### Phase 2 — High
None. No High-severity findings identified.

### Phase 3 — Medium

| # | Finding | Action |
|---|---|---|
| 1 | F-004 (SSRF residual) | Pin resolved IP, add IPv6 coverage, re-validate before any socket connect. |
| 2 | R-001 (Upload IDOR) | Persist uploader; enforce resource-based authorization in `Download`. |
| 3 | R-002 (Placeholder acceptance) | Startup-time config validation rejecting `<<set via user-secrets>>` outside Development. |
| 4 | R-003 (SSRF URL logged) | Strip query string before logging. |
| 5 | R-009 (Data Protection keys) | Persist keys to file system / blob / DB. |

### Phase 4 — Low

| # | Finding | Action |
|---|---|---|
| 6 | R-004 (Error traceId) | Strip traceId from anonymous `/Error` responses; render opaque short ID instead. |
| 7 | R-005 (Default route constraint) | Add `{id:int}` constraints; gate lab `Index` actions. |
| 8 | R-006 (Missing SRI) | Add `integrity` / `crossorigin` for CDN bootstrap. |
| 9 | R-007 (No packages.lock.json) | Enable lock file + commit. |
| 10 | R-008 (Unused CORS config) | Bind or remove `Cors:AllowedOrigins`. |
| 11 | R-010 (Trace log level) | Drop `Microsoft.AspNetCore` to `Information` in Development. |
| 12 | R-011 (Weak seed creds) | Rotate seed; force password reset on first admin login. |
| 13 | R-012 (EF key generation) | Use default `ValueGeneratedOnAdd()`. |
| 14 | R-013 (Anonymous diagnostics) | Add `[Authorize(Roles="ADMIN")]`. |
| 15 | R-014 (Missing antiforgery attr) | Add `[AutoValidateAntiforgeryToken]` explicitly. |
| 16 | R-015 (No SignInManager) | Switch to `SignInManager<User>.PasswordSignInAsync`. |
| 17 | R-016 (Anonymous comments) | Add `[Authorize]`; bind `author` server-side. |

---

## 10. Confidence Summary

| Confidence | Findings |
|---|---|
| High (>=95%) | F-001 (fixed), F-002 (fixed), F-003 (fixed), F-004 (residual), F-005 (fixed), F-006 (fixed), F-007 (fixed), F-008 (fixed), F-009 (fixed), F-010/F-011/F-013 (fixed), F-012 (fixed), F-014 (fixed), F-016 (fixed), F-017 (fixed), F-019 (fixed), F-020 (fixed), R-002, R-003, R-004, R-006, R-007, R-010, R-011, R-013, R-016 |
| Medium (50–94%) | R-001, R-005, R-008, R-009, R-012, R-014, R-015 |
| Low (<50%) | None |

---

## 11. End-of-report marker

*End of report.*