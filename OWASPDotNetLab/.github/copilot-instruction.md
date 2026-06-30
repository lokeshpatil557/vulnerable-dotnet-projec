# Copilot Instructions for OWASPDotNetLab

**Project:** OWASPDotNetLab — ASP.NET Core MVC Security Training Application  
**Purpose:** Guide Copilot and developers on secure coding practices based on security assessment findings  
**Reference:** See `reports/SECURITY_ASSESSMENT_REPORT.md` for detailed vulnerability analysis  

---

## Critical Security Rules

**These rules are NON-NEGOTIABLE and based on real vulnerabilities (CRITICAL severity) found in the codebase.**

### 1. Never Hardcode Secrets

❌ **DON'T:**
```csharp
const string ApiKey = "SUPER_SECRET_API_KEY";
const string JwtSecret = "HARDCODED_JWT_SECRET";

var connectionString = "Server=...;Password=SuperSecretPassword123!;User Id=sa;";
```

✅ **DO:**
```csharp
// Use Azure Key Vault
builder.Configuration.AddAzureKeyVault(
    new Uri($"https://{keyVaultName}.vault.azure.net/"),
    new DefaultAzureCredential());

// Use environment variables
var apiKey = Environment.GetEnvironmentVariable("API_KEY");
var jwtSecret = builder.Configuration["JwtSettings:Secret"];

// Use User Secrets for development (dotnet user-secrets init)
builder.Configuration.AddUserSecrets<Program>();
```

**Related Vulnerabilities:**
- VULN-004: Hardcoded API Keys and Secrets
- VULN-006: Hardcoded Database Connection String

---

### 2. Always Use Parameterized Queries (Never String Concatenation)

❌ **DON'T:**
```csharp
// SQL INJECTION VULNERABILITY
var sql = "SELECT * FROM Products WHERE Name LIKE '%" + q + "%'";
return _db.Products.FromSqlRaw(sql).ToList();

// Even worse with ExecuteSqlRaw
_db.Database.ExecuteSqlRaw($"DELETE FROM Users WHERE Id = {userId}");
```

✅ **DO:**
```csharp
// Use FromSqlInterpolated (parameterized)
return _db.Products
    .FromSqlInterpolated($"SELECT * FROM Products WHERE Name LIKE {'%' + q + '%'}")
    .ToList();

// BEST: Use LINQ-to-Entities (no SQL at all)
return _db.Products
    .Where(p => p.Name.Contains(q))
    .ToList();
```

**Related Vulnerabilities:**
- VULN-007: SQL Injection via FromSqlRaw Concatenation

---

### 3. Always Validate and Authorize Endpoints

❌ **DON'T:**
```csharp
public class AdminController : Controller
{
    public IActionResult Index()  // NO AUTHORIZATION CHECK
    {
        var users = _db.Users.ToList();
        return View(users);
    }

    [HttpPost("/api/transfer")]
    public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
    {
        // Client controls fromUserId - no ownership verification
        var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
        // ... rest of code
    }
}
```

✅ **DO:**
```csharp
[Authorize(Roles = "ADMIN")]  // Add authorization
public class AdminController : Controller
{
    [Authorize(Roles = "ADMIN")]
    public IActionResult Index()
    {
        var users = _db.Users.ToList();
        return View(users);
    }

    [Authorize]
    [HttpPost("/api/transfer")]
    public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
    {
        // Verify ownership: current user owns the "from" account
        var currentUserId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
        if (currentUserId != fromUserId)
            return Forbid();

        var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
        var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);
        
        if (from == null || to == null || amount <= 0)
            return BadRequest("Invalid transfer");

        from.Balance -= amount;
        to.Balance   += amount;
        _db.SaveChanges();

        return Ok(new { success = true });
    }
}
```

**Related Vulnerabilities:**
- VULN-001: Missing Authorization on Admin Index
- VULN-002: Unauthorized Money Transfer Without Ownership Verification

---

### 4. Hash Passwords - Never Store or Compare Plaintext

❌ **DON'T:**
```csharp
public User Authenticate(string username, string password)
{
    // CRITICAL: Plaintext password comparison
    return _db.Users.FirstOrDefault(u => 
        u.Username == username && u.Password == password);
}

public User Create(User user)
{
    // CRITICAL: Storing plaintext password
    _db.Users.Add(user);
    _db.SaveChanges();
    return user;
}
```

✅ **DO:**
```csharp
private readonly PasswordHasher<User> _hasher = new();

public User Authenticate(string username, string password)
{
    var user = _db.Users.FirstOrDefault(u => u.Username == username);
    if (user == null)
        return null;

    var verificationResult = _hasher.VerifyHashedPassword(user, user.PasswordHash, password);
    return verificationResult == PasswordVerificationResult.Success ? user : null;
}

public User Create(User user)
{
    // Hash password before storing
    user.PasswordHash = _hasher.HashPassword(user, user.Password);
    _db.Users.Add(user);
    _db.SaveChanges();
    return user;
}

// BEST: Use ASP.NET Identity
builder.Services.AddIdentity<IdentityUser, IdentityRole>()
    .AddEntityFrameworkStores<AppDbContext>();
```

**Related Vulnerabilities:**
- VULN-005: Plaintext Password Storage and Comparison

---

### 5. Prevent Mass Assignment - Use DTOs

❌ **DON'T:**
```csharp
[HttpPost]
public IActionResult Register([FromBody] User user)  // Direct model binding
{
    var created = _users.Create(user);  // Client can set Role, Balance, Id!
    return Ok(new { id = created.Id, role = created.Role });
}
```

✅ **DO:**
```csharp
public class RegisterRequest
{
    public string Username { get; set; }
    public string Password { get; set; }
    // NO Role, NO Balance, NO Id - prevents mass assignment
}

[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Register([FromBody] RegisterRequest request)
{
    if (!ModelState.IsValid)
        return BadRequest(ModelState);

    var user = new User
    {
        Username = request.Username,
        Password = request.Password,
        Role = "USER",      // Hard-coded server-side
        Balance = 0         // Hard-coded server-side
    };

    var created = _users.Create(user);
    return Ok(new { id = created.Id, username = created.Username });
}
```

**Related Vulnerabilities:**
- VULN-003: Mass Assignment Vulnerability in User Registration

---

## High-Priority Security Rules

### 6. Never Allow Unrestricted File Uploads

❌ **DON'T:**
```csharp
[HttpPost("/upload")]
public IActionResult Upload(IFormFile file)
{
    var fileName = Path.GetFileName(file.FileName);  // User controls filename
    var fullPath = Path.Combine(_env.WebRootPath, "uploads", fileName);
    
    using (var stream = new FileStream(fullPath, FileMode.Create))
    {
        file.CopyTo(stream);  // No size/type checking
    }
    
    return Ok(new { url = "/uploads/" + fileName });
}
```

✅ **DO:**
```csharp
private static readonly string[] AllowedExtensions = { ".jpg", ".jpeg", ".png", ".gif", ".pdf" };
private const long MaxFileSize = 5_242_880;  // 5 MB

[HttpPost("/upload")]
public IActionResult Upload(IFormFile file)
{
    if (file == null || file.Length == 0)
        return BadRequest("No file uploaded");

    // 1. Validate file size
    if (file.Length > MaxFileSize)
        return BadRequest($"File exceeds {MaxFileSize} bytes");

    // 2. Validate extension (whitelist)
    var extension = Path.GetExtension(file.FileName).ToLowerInvariant();
    if (!AllowedExtensions.Contains(extension))
        return BadRequest("File type not allowed");

    // 3. Validate MIME type
    var allowedMimes = new[] { "image/jpeg", "image/png", "image/gif", "application/pdf" };
    if (!allowedMimes.Contains(file.ContentType))
        return BadRequest("Invalid MIME type");

    // 4. Generate safe filename (ignore user input)
    var fileName = $"{Guid.NewGuid()}{extension}";
    var fullPath = Path.Combine(_env.WebRootPath, "uploads", fileName);

    // 5. Ensure path is still in uploads directory (prevent traversal)
    if (!Path.GetFullPath(fullPath).StartsWith(Path.GetFullPath(Path.Combine(_env.WebRootPath, "uploads"))))
        return BadRequest("Invalid file path");

    using (var stream = new FileStream(fullPath, FileMode.Create))
    {
        file.CopyTo(stream);
    }

    return Ok(new { fileName, size = file.Length, url = $"/uploads/{fileName}" });
}
```

**Related Vulnerabilities:**
- VULN-011: Unrestricted File Upload with Arbitrary File Type and Name

---

### 7. Never Use Html.Raw() with User Input (XSS Prevention)

❌ **DON'T:**
```csharp
// In Controller
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    return Content("<h1>Hello " + name + "</h1>", "text/html");  // XSS!
}

// In Razor View
<h1>@Html.Raw(Model.CommentBody)</h1>  <!-- XSS! -->
```

✅ **DO:**
```csharp
// In Controller
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    // HTML-encode user input
    var encodedName = System.Net.WebUtility.HtmlEncode(name);
    return Content($"<h1>Hello {encodedName}</h1>", "text/html");
}

// In Razor View (default behavior encodes)
<h1>@Model.CommentBody</h1>  <!-- Automatically encoded -->

// If HTML is required, sanitize it
@using HtmlSanitizer;
@{
    var sanitizer = new HtmlSanitizer();
    var safe = sanitizer.Sanitize(Model.CommentBody);
}
<div>@Html.Raw(safe)</div>
```

**Related Vulnerabilities:**
- VULN-008: Reflected XSS in Greet Endpoint
- VULN-009: Stored XSS in Comments

---

### 8. Block Server-Side Request Forgery (SSRF)

❌ **DON'T:**
```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    var client = _http.CreateClient();
    var result = await client.GetStringAsync(url);  // Any URL allowed!
    return Content(result, "text/plain");
}
```

✅ **DO:**
```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    // 1. Validate URL format
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        return BadRequest("Invalid URL");

    // 2. Allow only HTTPS
    if (uri.Scheme != Uri.UriSchemeHttps)
        return BadRequest("Only HTTPS is allowed");

    // 3. Block private/internal IP ranges
    var host = uri.Host;
    var ipAddress = System.Net.Dns.GetHostAddresses(host).FirstOrDefault();
    
    if (IsPrivateIpAddress(ipAddress))
        return BadRequest("Internal network access not allowed");

    // 4. Block dangerous hosts
    if (host == "localhost" || host == "127.0.0.1" || host == "169.254.169.254")
        return BadRequest("This host is not allowed");

    // 5. Add timeout and size limits
    var client = _http.CreateClient();
    client.Timeout = TimeSpan.FromSeconds(5);
    
    using var response = await client.GetAsync(url);
    if (response.Content.Headers.ContentLength > 1_000_000)  // 1 MB limit
        return BadRequest("Response too large");

    var result = await response.Content.ReadAsStringAsync();
    return Content(result, "text/plain");
}

private bool IsPrivateIpAddress(IPAddress ip)
{
    var bytes = ip.GetAddressBytes();
    return bytes[0] == 10 || 
           (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
           (bytes[0] == 192 && bytes[1] == 168);
}
```

**Related Vulnerabilities:**
- VULN-010: Server-Side Request Forgery (SSRF)

---

### 9. Enforce HTTPS and Secure Cookies

❌ **DON'T:**
```csharp
// Program.cs
var app = builder.Build();

if (app.Environment.IsDevelopment() || true)  // Always on!
{
    app.UseDeveloperExceptionPage();
}

// Cookie configuration
builder.Services.AddCookie(options =>
{
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;  // Allows HTTP!
    // Missing HttpOnly, SameSite
});
```

✅ **DO:**
```csharp
// Program.cs
var app = builder.Build();

// Only in development
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();  // Enable HSTS in production
}

app.UseHttpsRedirection();  // Redirect HTTP to HTTPS
app.UseStaticFiles();
app.UseRouting();

// Cookie security
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;  // Force HTTPS only
        options.Cookie.HttpOnly = true;  // Block JavaScript access
        options.Cookie.SameSite = SameSiteMode.Strict;  // CSRF protection
        options.ExpireTimeSpan = TimeSpan.FromMinutes(20);
        options.SlidingExpiration = true;
    });
```

**Related Vulnerabilities:**
- VULN-012: Developer Exception Page Always Enabled
- VULN-013: Missing HTTPS Enforcement
- VULN-014: Insecure Cookie Configuration

---

### 10. Add Anti-Forgery Token Validation

❌ **DON'T:**
```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    // No [ValidateAntiForgeryToken]
    // ...
}
```

✅ **DO:**
```csharp
[HttpPost]
[ValidateAntiForgeryToken]
public async Task<IActionResult> Login(string username, string password)
{
    // ... login logic
}

// In View
<form method="post">
    @Html.AntiForgeryToken()
    <input type="hidden" name="username">
    <input type="hidden" name="password">
    <button type="submit">Login</button>
</form>
```

**Related Vulnerabilities:**
- VULN-019: No Anti-Forgery Token Validation in Login

---

## Medium-Priority Security Rules

### 11. Implement Rate Limiting on Login

```csharp
[HttpPost]
[ValidateAntiForgeryToken]
public async Task<IActionResult> Login(string username, string password, IDistributedCache cache, ILogger<AuthController> logger)
{
    // Rate limiting: 5 attempts per 15 minutes
    var key = $"login_attempts_{username}";
    var attempts = await cache.GetAsync<int>(key) ?? 0;
    
    if (attempts >= 5)
    {
        logger.LogWarning($"Rate limit exceeded for user: {username}");
        ModelState.AddModelError("", "Too many login attempts. Try again later.");
        return View();
    }

    var user = _users.Authenticate(username, password);
    if (user == null)
    {
        attempts++;
        await cache.SetAsync(key, attempts, TimeSpan.FromMinutes(15));
        
        logger.LogWarning($"Failed login attempt for user: {username}");
        ModelState.AddModelError("", "Invalid username or password");
        return View();
    }

    // Success: clear attempts
    await cache.RemoveAsync(key);
    
    logger.LogInformation($"Successful login for user: {username}");
    
    // ... sign in user
}
```

**Related Vulnerabilities:**
- VULN-017: No Protection Against Brute Force

---

### 12. Remove Sensitive Configuration Endpoints

❌ **DON'T:**
```csharp
[HttpGet("/api/config")]
public IActionResult Config()
{
    return Ok(_config.AsEnumerable());  // Exposes all secrets!
}
```

✅ **DO:**
```csharp
// Delete this endpoint entirely
// If you need to expose config, only expose non-sensitive values:

[Authorize(Roles = "ADMIN")]
[HttpGet("/api/admin/public-config")]
public IActionResult PublicConfig()
{
    return Ok(new
    {
        AppName = "OWASPDotNetLab",
        Version = "1.0"
        // NEVER include secrets here
    });
}
```

**Related Vulnerabilities:**
- VULN-015: Exposure of Sensitive Configuration via API Endpoint

---

### 13. Implement Audit Logging for Sensitive Operations

```csharp
public class AuthController : Controller
{
    private readonly UserService _users;
    private readonly ILogger<AuthController> _logger;

    public AuthController(UserService users, ILogger<AuthController> logger)
    {
        _users = users;
        _logger = logger;
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string username, string password)
    {
        _logger.LogInformation($"Login attempt for user: {username}");

        var user = _users.Authenticate(username, password);
        if (user == null)
        {
            _logger.LogWarning($"Failed login for user: {username} from IP: {HttpContext.Connection.RemoteIpAddress}");
            ModelState.AddModelError("", "Invalid credentials");
            return View();
        }

        _logger.LogInformation($"Successful login for user: {user.Username} (ID: {user.Id})");
        // ... sign in
    }
}
```

**Related Vulnerabilities:**
- VULN-020: No Audit Logging of Sensitive Operations

---

## Code Review Checklist

When writing code, ensure:

- [ ] **No hardcoded secrets** — All credentials in secrets management
- [ ] **Parameterized queries** — No string concatenation in SQL
- [ ] **Authorization checks** — `[Authorize]` on sensitive endpoints
- [ ] **Ownership validation** — Verify user owns the resource
- [ ] **Input validation** — All user input validated
- [ ] **Output encoding** — No `Html.Raw()` with user data
- [ ] **Password hashing** — Never plaintext passwords
- [ ] **File uploads safe** — Extension, MIME, size limits enforced
- [ ] **HTTPS enforced** — Redirect HTTP to HTTPS
- [ ] **Cookies secure** — Secure, HttpOnly, SameSite flags set
- [ ] **Anti-forgery tokens** — Added to all POST forms
- [ ] **Rate limiting** — Applied to login and sensitive endpoints
- [ ] **Audit logging** — Security events logged
- [ ] **Error handling** — No sensitive details in error messages
- [ ] **Dependencies updated** — Run `dotnet list package --vulnerable`

---

## Useful Commands

```bash
# Check for vulnerable packages
dotnet list package --vulnerable

# Check installed packages with versions
dotnet list package

# Check transitive dependencies
dotnet list package --include-transitive

# Add user secrets for development
dotnet user-secrets init
dotnet user-secrets set "ApiKey" "your-key-here"
```

---

## Resources

- **Security Assessment Report:** `reports/SECURITY_ASSESSMENT_REPORT.md`
- **OWASP Top 10:** https://owasp.org/www-project-top-ten/
- **ASP.NET Core Security:** https://docs.microsoft.com/en-us/aspnet/core/security/
- **CWE List:** https://cwe.mitre.org/

---

## Questions?

Refer to the detailed vulnerability findings in `reports/SECURITY_ASSESSMENT_REPORT.md` for:
- Specific exploitation scenarios
- Business impact of each vulnerability
- Exact code locations and line numbers
- Extended remediation guidance
