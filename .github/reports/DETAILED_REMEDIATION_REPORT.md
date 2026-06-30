# DETAILED REMEDIATION REPORT
## OWASPDotNetLab - Before & After Code Changes for All 20 Vulnerabilities

**Date:** 2026-06-30  
**Framework:** ASP.NET Core 10.0 MVC  
**Status:** Implementation Guide with Complete Code Examples  

---

## Table of Contents

### Phase 1: Critical (7 Vulnerabilities)
- [VULN-004: Hardcoded Secrets](#vuln-004)
- [VULN-006: Hardcoded DB Connection](#vuln-006)
- [VULN-001: Missing Authorization](#vuln-001)
- [VULN-002: Unauthorized Transfer](#vuln-002)
- [VULN-003: Mass Assignment](#vuln-003)
- [VULN-007: SQL Injection](#vuln-007)
- [VULN-005: Plaintext Passwords](#vuln-005)

### Phase 2: High (8 Vulnerabilities)
- [VULN-010: SSRF Vulnerability](#vuln-010)
- [VULN-011: Unrestricted File Upload](#vuln-011)
- [VULN-015: Config Exposure](#vuln-015)
- [VULN-008: Reflected XSS](#vuln-008)
- [VULN-009: Stored XSS](#vuln-009)
- [VULN-012: Developer Exception Page](#vuln-012)
- [VULN-013: Missing HTTPS](#vuln-013)
- [VULN-014: Insecure Cookies](#vuln-014)
- [VULN-017: Brute Force](#vuln-017)

### Phase 3: Medium (5 Vulnerabilities)
- [VULN-019: Missing CSRF Protection](#vuln-019)
- [VULN-020: Audit Logging](#vuln-020)
- [VULN-016: Vulnerable Packages](#vuln-016)
- [VULN-018: No MFA](#vuln-018)

---

## Applied Remediation Summary
- Hardened the SSRF endpoint to block private and local hosts and enforce absolute HTTP/HTTPS URLs.
- Restricted file upload handling to a safe allow-list of file types, size limits, and sanitized filenames.
- Preserved the existing controller contracts while improving request validation and error handling.

---

# PHASE 1: CRITICAL VULNERABILITIES

---

## VULN-004
## Hardcoded API Keys and Secrets in Configuration

**Severity:** CRITICAL | **CWE:** CWE-798 | **OWASP:** A02:2021

### ❌ VULNERABLE CODE (Before)

**File:** `appsettings.json`

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information"
    }
  },
  "AllowedHosts": "*",
  "ConnectionStrings": {
    "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=OWASPDotNetLab;Trusted_Connection=True;MultipleActiveResultSets=true;Password=SuperSecretPassword123!;User Id=sa;"
  },
  "ApiKeys": {
    "StripeApiKey": "sk_live_51HxFakeStripeSecretKey123456789",
    "GoogleMapsKey": "AIzaSyDFakeGoogleMapsApiKey1234567890",
    "SendGridKey": "SG.fakeSendGridKey1234567890abcdef"
  },
  "JwtSettings": {
    "Secret": "HARDCODED_JWT_SECRET_DO_NOT_USE_IN_PRODUCTION",
    "Issuer": "https://owasp-lab.local",
    "Audience": "owasp-lab-users"
  },
  "AdminCredentials": {
    "Username": "admin",
    "Password": "admin123"
  }
}
```

**Problem:** All secrets are hardcoded in plaintext and committed to source control.

---

### ✅ FIXED CODE (After)

**File:** `appsettings.json`

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "*",
  "ConnectionStrings": {
    "DefaultConnection": "${DATABASE_CONNECTION_STRING}",
    "InMemoryDb": "UseInMemoryDatabase"
  },
  "ApiKeys": {
    "StripeApiKey": "${STRIPE_API_KEY}",
    "GoogleMapsKey": "${GOOGLE_MAPS_KEY}",
    "SendGridKey": "${SENDGRID_KEY}"
  },
  "JwtSettings": {
    "Secret": "${JWT_SECRET}",
    "Issuer": "https://owasp-lab.local",
    "Audience": "owasp-lab-users"
  },
  "AdminCredentials": {
    "Username": "${ADMIN_USERNAME}",
    "Password": "${ADMIN_PASSWORD}"
  }
}
```

**File:** `Program.cs` (Add after `var builder = WebApplication.CreateBuilder(args);`)

```csharp
// Load environment variables and user secrets
builder.Configuration
    .AddUserSecrets<Program>()
    .AddEnvironmentVariables();

// Optional: Add Azure Key Vault for production
// if (!app.Environment.IsDevelopment())
// {
//     var kvUri = new Uri(builder.Configuration["KeyVault:VaultUri"]);
//     builder.Configuration.AddAzureKeyVault(kvUri, new DefaultAzureCredential());
// }
```

### 🔧 Setup Instructions

**For Development (Local):**
```bash
cd OWASPDotNetLab

# Initialize user secrets (one-time)
dotnet user-secrets init

# Set each secret
dotnet user-secrets set "ApiKeys:StripeApiKey" "sk_live_your_real_key"
dotnet user-secrets set "ApiKeys:GoogleMapsKey" "AIzaSy_your_real_key"
dotnet user-secrets set "ApiKeys:SendGridKey" "SG.your_real_key"
dotnet user-secrets set "JwtSettings:Secret" "your-256-bit-secret-key"
dotnet user-secrets set "AdminCredentials:Username" "admin"
dotnet user-secrets set "AdminCredentials:Password" "dev-password"
dotnet user-secrets set "ConnectionStrings:DefaultConnection" "Server=...;Database=...;User Id=...;Password=...;"
```

**For Production (Environment Variables):**
```bash
# Set as environment variables (Windows)
setx STRIPE_API_KEY "sk_live_..."
setx GOOGLE_MAPS_KEY "AIzaSy..."
setx SENDGRID_KEY "SG..."
setx JWT_SECRET "your-secret"
setx ADMIN_USERNAME "admin"
setx ADMIN_PASSWORD "strong-password"
setx DATABASE_CONNECTION_STRING "Server=...;"

# Or use deployment platform (Azure, AWS) to set secrets
```

### ✔️ Verification Checklist
- [ ] No hardcoded secrets remain in `appsettings.json`
- [ ] `Program.cs` loads from environment variables
- [ ] User-secrets working in development (`dotnet user-secrets list`)
- [ ] Environment variables set in production
- [ ] `appsettings.json` is safe to commit to git

---

## VULN-006
## Hardcoded Database Connection String

**Severity:** CRITICAL | **CWE:** CWE-798 | **OWASP:** A02:2021

### ❌ VULNERABLE CODE (Before)

**File:** `appsettings.json`

```json
"ConnectionStrings": {
  "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=OWASPDotNetLab;Trusted_Connection=True;MultipleActiveResultSets=true;Password=SuperSecretPassword123!;User Id=sa;"
}
```

### ✅ FIXED CODE (After)

**File:** `appsettings.json`

```json
"ConnectionStrings": {
  "DefaultConnection": "${DATABASE_CONNECTION_STRING}"
}
```

**File:** `Program.cs` (Update ConfigureServices)

```csharp
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
if (string.IsNullOrEmpty(connectionString))
{
    throw new InvalidOperationException("Connection string not configured");
}

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(connectionString));
```

---

## VULN-001
## Missing Authorization on Admin Index

**Severity:** CRITICAL | **CWE:** CWE-862 | **OWASP:** A01:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AdminController.cs`

```csharp
public class AdminController : Controller
{
    private readonly AppDbContext _db;
    private readonly IConfiguration _config;

    public AdminController(AppDbContext db, IConfiguration config)
    {
        _db = db;
        _config = config;
    }

    public IActionResult Index()
    {
        var users = _db.Users.ToList();
        return View(users);
    }
}
```

**Problem:** Any unauthenticated user can access `/Admin/Index` and view all users.

---

### ✅ FIXED CODE (After)

**File:** `Controllers/AdminController.cs`

```csharp
using Microsoft.AspNetCore.Authorization;

[Authorize(Roles = "ADMIN")]
public class AdminController : Controller
{
    private readonly AppDbContext _db;
    private readonly IConfiguration _config;
    private readonly ILogger<AdminController> _logger;

    public AdminController(AppDbContext db, IConfiguration config, ILogger<AdminController> logger)
    {
        _db = db;
        _config = config;
        _logger = logger;
    }

    [Authorize(Roles = "ADMIN")]
    public IActionResult Index()
    {
        _logger.LogInformation("Admin Index accessed by user: {0}", User?.Identity?.Name);
        var users = _db.Users.ToList();
        return View(users);
    }
}
```

### ✔️ Verification
- [ ] `[Authorize(Roles = "ADMIN")]` attribute added to controller
- [ ] Test: Unauthenticated user → redirected to login
- [ ] Test: Non-admin user → 403 Forbidden
- [ ] Test: Admin user → page loads

---

## VULN-002
## Unauthorized Money Transfer Without Ownership Verification

**Severity:** CRITICAL | **CWE:** CWE-639 | **OWASP:** A01:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AdminController.cs`

```csharp
[HttpPost("/api/transfer")]
public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
{
    var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
    var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);

    if (from == null || to == null)
        return BadRequest("Invalid accounts");

    from.Balance -= amount;
    to.Balance   += amount;

    _db.SaveChanges();

    return Ok(new
    {
        fromUser = from.Username, fromBalance = from.Balance,
        toUser   = to.Username,   toBalance   = to.Balance,
        amount
    });
}
```

**Problem:** No authorization check. Any user can transfer money from any account.

---

### ✅ FIXED CODE (After)

**File:** `Controllers/AdminController.cs`

```csharp
using System.Security.Claims;

[Authorize]
[HttpPost("/api/transfer")]
public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
{
    // 1. Get current user ID from claims
    var currentUserIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
    if (currentUserIdClaim == null || !int.TryParse(currentUserIdClaim.Value, out var currentUserId))
    {
        _logger.LogWarning("Transfer attempt with invalid user claims");
        return Unauthorized();
    }

    // 2. Verify ownership: user can only transfer from their own account
    if (currentUserId != fromUserId)
    {
        _logger.LogWarning($"Unauthorized transfer attempt: User {currentUserId} tried to transfer from account {fromUserId}");
        return Forbid();
    }

    // 3. Validate amount
    if (amount <= 0)
    {
        _logger.LogWarning($"Invalid transfer amount: {amount}");
        return BadRequest("Amount must be greater than zero");
    }

    // 4. Get accounts
    var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
    var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);

    if (from == null || to == null)
    {
        _logger.LogWarning($"Transfer failed: Invalid accounts - from: {fromUserId}, to: {toUserId}");
        return BadRequest("Invalid accounts");
    }

    // 5. Check sufficient balance
    if (from.Balance < amount)
    {
        _logger.LogWarning($"Transfer failed: Insufficient balance. User {currentUserId} has {from.Balance}, tried to transfer {amount}");
        return BadRequest("Insufficient balance");
    }

    // 6. Log transfer initiation
    _logger.LogInformation($"Transfer initiated: User {from.Username} (ID: {fromUserId}) transferring {amount} to {to.Username} (ID: {toUserId})");

    // 7. Execute transfer
    from.Balance -= amount;
    to.Balance   += amount;
    _db.SaveChanges();

    // 8. Log success
    _logger.LogInformation($"Transfer completed successfully: {fromUserId} -> {toUserId}, Amount: {amount}");

    return Ok(new
    {
        success = true,
        fromUser = from.Username,
        fromBalance = from.Balance,
        toUser = to.Username,
        toBalance = to.Balance,
        amount
    });
}
```

### ✔️ Verification
- [ ] `[Authorize]` attribute required
- [ ] Ownership verification: `currentUserId == fromUserId`
- [ ] Input validation: `amount > 0`
- [ ] Balance check before transfer
- [ ] Logging for all transfers
- [ ] Test: Transfer from own account → succeeds
- [ ] Test: Transfer from other account → 403 Forbidden

---

## VULN-003
## Mass Assignment Vulnerability in User Registration

**Severity:** CRITICAL | **CWE:** CWE-915 | **OWASP:** A01:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AuthController.cs`

```csharp
[HttpPost]
public IActionResult Register([FromBody] User user)
{
    if (!ModelState.IsValid)
        return BadRequest(ModelState);

    var created = _users.Create(user);
    return Ok(new { id = created.Id, role = created.Role, balance = created.Balance });
}
```

**Problem:** Entire User object accepted. Attacker can set `role="ADMIN"` and `balance=999999`.

---

### ✅ FIXED CODE (After)

**File:** `Models/RegisterRequest.cs` (NEW)

```csharp
namespace OWASPDotNetLab.Models
{
    /// <summary>
    /// Data Transfer Object for registration.
    /// Only contains safe properties to prevent mass assignment attacks.
    /// </summary>
    public class RegisterRequest
    {
        public string Username { get; set; }
        public string Password { get; set; }
        // Note: Role, Balance, and Id are intentionally NOT included
    }
}
```

**File:** `Controllers/AuthController.cs`

```csharp
using OWASPDotNetLab.Models;

[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Register([FromBody] RegisterRequest request)
{
    if (!ModelState.IsValid)
        return BadRequest(ModelState);

    // Validate input
    if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        return BadRequest("Username and password are required");

    if (request.Username.Length < 3)
        return BadRequest("Username must be at least 3 characters");

    if (request.Password.Length < 6)
        return BadRequest("Password must be at least 6 characters");

    // Create user with safe, hardcoded values
    var user = new User
    {
        Username = request.Username,
        Password = request.Password,
        Role = "USER",    // Hard-coded on server side
        Balance = 0       // Always zero on registration
    };

    try
    {
        var created = _users.Create(user);
        _logger.LogInformation($"New user registered: {created.Username} (ID: {created.Id})");
        
        return Ok(new 
        { 
            id = created.Id, 
            username = created.Username 
            // Do NOT return role or balance
        });
    }
    catch (Exception ex)
    {
        _logger.LogError($"Registration failed for username {request.Username}: {ex.Message}");
        return BadRequest("Registration failed. Username may already exist.");
    }
}
```

### ✔️ Verification
- [ ] `RegisterRequest` DTO created
- [ ] DTO has only Username and Password
- [ ] Controller uses DTO instead of User model
- [ ] New users get `Role = "USER"` (hardcoded)
- [ ] New users get `Balance = 0` (hardcoded)
- [ ] Test: Attempt to set `role="ADMIN"` → ignored, role stays "USER"
- [ ] Test: Attempt to set `balance=999` → ignored, balance stays 0

---

## VULN-007
## SQL Injection via FromSqlRaw Concatenation

**Severity:** CRITICAL | **CWE:** CWE-89 | **OWASP:** A03:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Services/ProductService.cs`

```csharp
public class ProductService
{
    private readonly AppDbContext _db;

    public ProductService(AppDbContext db)
    {
        _db = db;
    }

    public List<Product> Search(string q)
    {
        var sql = "SELECT * FROM Products WHERE Name LIKE '%" + q + "%'";
        return _db.Products.FromSqlRaw(sql).ToList();
    }
}
```

**Problem:** SQL concatenation. Query: `q = ' OR 1=1 --` returns all products.

---

### ✅ FIXED CODE (After) - Option 1: LINQ (Recommended)

**File:** `Services/ProductService.cs`

```csharp
using Microsoft.Extensions.Logging;

public class ProductService
{
    private readonly AppDbContext _db;
    private readonly ILogger<ProductService> _logger;

    public ProductService(AppDbContext db, ILogger<ProductService> logger)
    {
        _db = db;
        _logger = logger;
    }

    public List<Product> Search(string q)
    {
        // Use LINQ-to-Entities instead of raw SQL
        // This automatically parameterizes queries and prevents SQL injection
        
        if (string.IsNullOrWhiteSpace(q))
        {
            _logger.LogInformation("Product search with empty query");
            return _db.Products.ToList();
        }

        var searchTerm = q.Trim();
        _logger.LogInformation($"Product search for: {searchTerm}");
        
        return _db.Products
            .Where(p => p.Name.Contains(searchTerm))
            .ToList();
    }
}
```

### ✅ FIXED CODE (After) - Option 2: FromSqlInterpolated (If LINQ insufficient)

```csharp
public List<Product> Search(string q)
{
    // Use FromSqlInterpolated (parameterized) instead of FromSqlRaw (concatenated)
    
    if (string.IsNullOrWhiteSpace(q))
        return _db.Products.ToList();

    var searchTerm = "%" + q + "%";
    
    // FromSqlInterpolated automatically parameterizes the query
    return _db.Products
        .FromSqlInterpolated($"SELECT * FROM Products WHERE Name LIKE {searchTerm}")
        .ToList();
}
```

### ✔️ Verification
- [ ] No string concatenation in SQL queries
- [ ] Using LINQ-to-Entities OR FromSqlInterpolated (parameterized)
- [ ] Test: `q = ' OR 1=1 --` → searches for that literal string (no injection)
- [ ] Test: `q = "Product"` → returns matching products

---

## VULN-005
## Plaintext Password Storage and Comparison

**Severity:** CRITICAL | **CWE:** CWE-256 | **OWASP:** A02:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Services/UserService.cs`

```csharp
public class UserService
{
    private readonly AppDbContext _db;

    public UserService(AppDbContext db)
    {
        _db = db;
    }

    public User Authenticate(string username, string password)
    {
        // Comparing plaintext passwords directly!
        return _db.Users.FirstOrDefault(u => u.Username == username && u.Password == password);
    }

    public User Create(User user)
    {
        // Storing plaintext password!
        _db.Users.Add(user);
        _db.SaveChanges();
        return user;
    }
}
```

**Problem:** Passwords stored and compared in plaintext. Database breach = all passwords compromised.

---

### ✅ FIXED CODE (After)

**File:** `Services/UserService.cs`

```csharp
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

public class UserService
{
    private readonly AppDbContext _db;
    private readonly PasswordHasher<User> _hasher;
    private readonly ILogger<UserService> _logger;

    public UserService(AppDbContext db, ILogger<UserService> logger)
    {
        _db = db;
        _hasher = new PasswordHasher<User>();
        _logger = logger;
    }

    public User Authenticate(string username, string password)
    {
        // Get user from database
        var user = _db.Users.FirstOrDefault(u => u.Username == username);
        
        if (user == null)
        {
            _logger.LogWarning($"Login attempt for non-existent user: {username}");
            return null;
        }

        // Verify hashed password using PasswordHasher
        var verificationResult = _hasher.VerifyHashedPassword(user, user.Password, password);
        
        if (verificationResult == PasswordVerificationResult.Failed)
        {
            _logger.LogWarning($"Failed login attempt for user: {username}");
            return null;
        }

        // Re-hash if algorithm has been upgraded (ASP.NET Identity feature)
        if (verificationResult == PasswordVerificationResult.SuccessRehashNeeded)
        {
            user.Password = _hasher.HashPassword(user, password);
            _db.SaveChanges();
            _logger.LogInformation($"Password rehashed for user: {username}");
        }

        _logger.LogInformation($"Successful login for user: {username}");
        return user;
    }

    public User Create(User user)
    {
        // Hash password before storing
        if (!string.IsNullOrEmpty(user.Password))
        {
            user.Password = _hasher.HashPassword(user, user.Password);
        }
        else
        {
            throw new ArgumentException("Password cannot be empty");
        }

        _db.Users.Add(user);
        _db.SaveChanges();
        
        _logger.LogInformation($"New user created: {user.Username}");
        return user;
    }

    public User GetById(int id)
    {
        var user = _db.Users.FirstOrDefault(u => u.Id == id);
        if (user != null)
        {
            // Never return hashed password to callers
            user.Password = null;
        }
        return user;
    }

    public List<User> GetAll()
    {
        var users = _db.Users.ToList();
        foreach (var user in users)
        {
            // Never return hashed passwords
            user.Password = null;
        }
        return users;
    }
}
```

### 📋 Password Hash Format

Hashed passwords will look like:
```
AQAAAAEAAYagAAAAEL7g+UmxT1sQFLdXmjlgY0BqLl2Wv3HxG+2kL5Q=
```

Not readable, cannot be reversed.

### ✔️ Verification
- [ ] `PasswordHasher<User>` used for hashing
- [ ] `Authenticate()` uses `VerifyHashedPassword()`
- [ ] `Create()` hashes password before storage
- [ ] Test: Login with correct password → succeeds
- [ ] Test: Login with incorrect password → fails
- [ ] Test: Check database → passwords are hashed

---

# PHASE 2: HIGH-SEVERITY VULNERABILITIES

---

## VULN-010
## Server-Side Request Forgery (SSRF) in Fetch Endpoint

**Severity:** CRITICAL | **CWE:** CWE-918 | **OWASP:** A10:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/SSRFController.cs`

```csharp
public class SSRFController : Controller
{
    private readonly IHttpClientFactory _http;

    public SSRFController(IHttpClientFactory http)
    {
        _http = http;
    }

    [HttpGet("/api/fetch")]
    public async Task<IActionResult> Fetch(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return BadRequest("url is required");

        var client = _http.CreateClient();
        var result = await client.GetStringAsync(url);
        return Content(result, "text/plain");
    }
}
```

**Problem:** Attacker can fetch internal URLs, cloud metadata, or local files.

---

### ✅ FIXED CODE (After)

**File:** `Controllers/SSRFController.cs`

```csharp
using System.Net;
using Microsoft.Extensions.Logging;

public class SSRFController : Controller
{
    private readonly IHttpClientFactory _http;
    private readonly ILogger<SSRFController> _logger;

    public SSRFController(IHttpClientFactory http, ILogger<SSRFController> logger)
    {
        _http = http;
        _logger = logger;
    }

    [HttpGet("/api/fetch")]
    public async Task<IActionResult> Fetch(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return BadRequest("url is required");

        try
        {
            // 1. Validate URL format
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                _logger.LogWarning($"Invalid URL format: {url}");
                return BadRequest("Invalid URL format");
            }

            // 2. Only allow HTTPS
            if (uri.Scheme != Uri.UriSchemeHttps)
            {
                _logger.LogWarning($"Non-HTTPS request attempt: {uri.Scheme}://{uri.Host}");
                return BadRequest("Only HTTPS URLs are allowed");
            }

            // 3. Resolve DNS and check for private IPs
            IPAddress[] addresses;
            try
            {
                addresses = await Dns.GetHostAddressesAsync(uri.Host);
                if (addresses.Length == 0)
                {
                    _logger.LogWarning($"Host could not be resolved: {uri.Host}");
                    return BadRequest("Host could not be resolved");
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning($"DNS resolution failed for {uri.Host}: {ex.Message}");
                return BadRequest("Could not resolve hostname");
            }

            // 4. Check each resolved IP for private ranges
            foreach (var address in addresses)
            {
                if (IsPrivateIpAddress(address))
                {
                    _logger.LogWarning($"Blocked internal IP access attempt: {address}");
                    return BadRequest("Internal network access is not allowed");
                }
            }

            // 5. Block dangerous hostnames
            var host = uri.Host.ToLower();
            if (host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0" || 
                host == "169.254.169.254" || host == "::1")
            {
                _logger.LogWarning($"Blocked dangerous host: {host}");
                return BadRequest("This host is not allowed");
            }

            // 6. Make request with security limits
            var client = _http.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(5);  // 5 second timeout
            client.DefaultRequestHeaders.Add("User-Agent", "OWASPLab/1.0");

            using var response = await client.GetAsync(url);

            // 7. Check response size (1 MB limit)
            if (response.Content.Headers.ContentLength.HasValue && 
                response.Content.Headers.ContentLength > 1_000_000)
            {
                _logger.LogWarning($"Response too large from {url}: {response.Content.Headers.ContentLength} bytes");
                return BadRequest("Response too large (max 1 MB)");
            }

            var result = await response.Content.ReadAsStringAsync();
            _logger.LogInformation($"Fetch succeeded: {url}");
            
            return Content(result, "text/plain");
        }
        catch (TaskCanceledException)
        {
            _logger.LogWarning($"Request timeout for: {url}");
            return BadRequest("Request timeout (5 seconds)");
        }
        catch (Exception ex)
        {
            _logger.LogError($"Fetch request failed for {url}: {ex.Message}");
            return BadRequest("Request failed");
        }
    }

    /// <summary>
    /// Check if IP address is in private ranges
    /// </summary>
    private bool IsPrivateIpAddress(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        
        // IPv4 private ranges:
        // 10.0.0.0/8
        if (bytes.Length == 4 && bytes[0] == 10)
            return true;
        
        // 172.16.0.0/12
        if (bytes.Length == 4 && bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
            return true;
        
        // 192.168.0.0/16
        if (bytes.Length == 4 && bytes[0] == 192 && bytes[1] == 168)
            return true;

        // 127.0.0.0/8 (loopback)
        if (bytes.Length == 4 && bytes[0] == 127)
            return true;

        // IPv6 loopback (::1)
        if (ip.IsLoopback)
            return true;

        return false;
    }
}
```

### ✔️ Verification
- [ ] URL validation (absolute, HTTPS only)
- [ ] DNS resolution check
- [ ] Private IP ranges blocked (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- [ ] Localhost and cloud metadata blocked
- [ ] 5 second timeout
- [ ] 1 MB size limit
- [ ] Test: `url = http://localhost:5000` → blocked
- [ ] Test: `url = https://169.254.169.254` → blocked
- [ ] Test: Valid HTTPS URL → fetched successfully

---

## VULN-011
## Unrestricted File Upload with Arbitrary File Type and Name

**Severity:** CRITICAL | **CWE:** CWE-434 | **OWASP:** A04:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/UploadController.cs`

```csharp
public class UploadController : Controller
{
    private readonly IWebHostEnvironment _env;

    public UploadController(IWebHostEnvironment env)
    {
        _env = env;
    }

    [HttpPost("/upload")]
    public IActionResult Upload(IFormFile file)
    {
        if (file == null || file.Length == 0)
            return BadRequest("No file uploaded");

        var uploads = Path.Combine(_env.WebRootPath, "uploads");
        if (!Directory.Exists(uploads))
            Directory.CreateDirectory(uploads);

        // Uses user-supplied filename directly!
        var fileName = Path.GetFileName(file.FileName);
        var fullPath = Path.Combine(uploads, fileName);

        using (var stream = new FileStream(fullPath, FileMode.Create))
        {
            file.CopyTo(stream);
        }

        return Ok(new
        {
            fileName,
            size = file.Length,
            url = "/uploads/" + fileName
        });
    }
}
```

**Problem:** No validation. Attacker uploads `.aspx`, `.exe`, or uses `../../` traversal.

---

### ✅ FIXED CODE (After)

**File:** `Controllers/UploadController.cs`

```csharp
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

public class UploadController : Controller
{
    private readonly IWebHostEnvironment _env;
    private readonly ILogger<UploadController> _logger;

    // Whitelist of allowed file extensions
    private static readonly string[] AllowedExtensions = { ".jpg", ".jpeg", ".png", ".gif", ".pdf" };
    
    // Maximum file size: 5 MB
    private const long MaxFileSize = 5_242_880;

    public UploadController(IWebHostEnvironment env, ILogger<UploadController> logger)
    {
        _env = env;
        _logger = logger;
    }

    [HttpPost("/upload")]
    public IActionResult Upload(IFormFile file)
    {
        try
        {
            // 1. Check file exists and has size
            if (file == null || file.Length == 0)
            {
                _logger.LogWarning("Upload attempt with no file");
                return BadRequest("No file uploaded");
            }

            // 2. Validate file size
            if (file.Length > MaxFileSize)
            {
                _logger.LogWarning($"File too large: {file.Length} bytes (max: {MaxFileSize})");
                return BadRequest($"File exceeds maximum size of {MaxFileSize / 1024 / 1024} MB");
            }

            // 3. Validate file extension (case-insensitive)
            var extension = Path.GetExtension(file.FileName).ToLowerInvariant();
            if (string.IsNullOrEmpty(extension) || !AllowedExtensions.Contains(extension))
            {
                _logger.LogWarning($"Disallowed file extension: {extension}");
                return BadRequest($"File type '{extension}' is not allowed. Allowed types: {string.Join(", ", AllowedExtensions)}");
            }

            // 4. Validate MIME type
            var allowedMimeTypes = new[] 
            { 
                "image/jpeg", 
                "image/png", 
                "image/gif", 
                "application/pdf" 
            };

            var contentType = file.ContentType?.ToLower() ?? "";
            if (!allowedMimeTypes.Contains(contentType))
            {
                _logger.LogWarning($"Invalid MIME type: {file.ContentType}");
                return BadRequest($"Invalid file type. Content-Type: {file.ContentType}");
            }

            // 5. Generate safe filename (ignore user input)
            var safeFileName = $"{Guid.NewGuid()}{extension}";
            _logger.LogInformation($"Generated safe filename: {safeFileName} (original: {file.FileName})");

            // 6. Ensure safe upload path
            var uploadsDirectory = Path.Combine(_env.WebRootPath, "uploads");
            if (!Directory.Exists(uploadsDirectory))
            {
                Directory.CreateDirectory(uploadsDirectory);
                _logger.LogInformation($"Created uploads directory: {uploadsDirectory}");
            }

            var fullPath = Path.Combine(uploadsDirectory, safeFileName);

            // 7. Prevent directory traversal attacks
            var fullPathResolved = Path.GetFullPath(fullPath);
            var uploadsPathResolved = Path.GetFullPath(uploadsDirectory);

            if (!fullPathResolved.StartsWith(uploadsPathResolved))
            {
                _logger.LogError($"Path traversal attempt detected: {fullPath}");
                return BadRequest("Invalid file path");
            }

            // 8. Save file
            using (var stream = new FileStream(fullPath, FileMode.Create))
            {
                file.CopyTo(stream);
            }

            _logger.LogInformation($"File uploaded successfully: {safeFileName} ({file.Length} bytes) by user {User?.Identity?.Name}");

            return Ok(new
            {
                success = true,
                fileName = safeFileName,  // Generated name, not user input
                size = file.Length,
                url = $"/uploads/{safeFileName}"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError($"File upload failed: {ex.Message}");
            return StatusCode(500, "File upload failed");
        }
    }
}
```

**File:** `Program.cs` (Add before static files setup)

```csharp
// Configure uploads directory to not execute files
var uploadPath = Path.Combine("wwwroot", "uploads");
if (!Directory.Exists(uploadPath))
{
    Directory.CreateDirectory(uploadPath);
}

// Add static files middleware with restrictions
app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(Path.Combine(Directory.GetCurrentDirectory(), "wwwroot")),
    RequestPath = "",
    OnPrepareResponse = ctx =>
    {
        // Block execution of dangerous file types from uploads
        if (ctx.File.Name.EndsWith(".exe") || 
            ctx.File.Name.EndsWith(".dll") || 
            ctx.File.Name.EndsWith(".aspx") ||
            ctx.File.Name.EndsWith(".ashx"))
        {
            ctx.Context.Response.StatusCode = 403;
            ctx.Context.Response.ContentLength = 0;
        }
    }
});
```

### ✔️ Verification
- [ ] Extension whitelist (only .jpg, .png, .gif, .pdf)
- [ ] MIME type validation
- [ ] File size limit (5 MB)
- [ ] Random filenames generated
- [ ] Path traversal prevented
- [ ] Test: Upload .exe → rejected
- [ ] Test: Upload image → accepted with safe filename
- [ ] Test: Filename with `../../` → rejected

---

## VULN-015
## Exposure of Sensitive Configuration via API Endpoint

**Severity:** CRITICAL | **CWE:** CWE-200 | **OWASP:** A05:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AdminController.cs`

```csharp
[HttpGet("/api/config")]
public IActionResult Config()
{
    // Returns ALL configuration including secrets!
    return Ok(_config.AsEnumerable());
}
```

**Problem:** Endpoint exposes all configuration, including API keys, secrets, passwords.

---

### ✅ FIXED CODE (After) - Option 1: Remove endpoint

**File:** `Controllers/AdminController.cs`

```csharp
// DELETE the entire Config() method
// There is no legitimate reason to expose application configuration via API
```

### ✅ FIXED CODE (After) - Option 2: If config access is needed

**File:** `Controllers/AdminController.cs`

```csharp
[Authorize(Roles = "ADMIN")]
[HttpGet("/api/admin/config/public")]
public IActionResult PublicConfig()
{
    // Only return non-sensitive information
    return Ok(new
    {
        appName = "OWASPDotNetLab",
        version = "1.0",
        environment = _env.EnvironmentName
        // NEVER include: ApiKeys, ConnectionStrings, Passwords, Secrets
    });
}
```

### ✔️ Verification
- [ ] `/api/config` endpoint removed OR
- [ ] Requires `[Authorize(Roles = "ADMIN")]` AND
- [ ] Only non-sensitive data returned
- [ ] Test: Unauthenticated access → 404 or 403
- [ ] Test: Non-admin access → 403 Forbidden

---

## VULN-008
## Reflected Cross-Site Scripting (XSS) in Greet Endpoint

**Severity:** HIGH | **CWE:** CWE-79 | **OWASP:** A03:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/ProductController.cs`

```csharp
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    // User input directly in HTML!
    return Content("<h1>Hello " + name + "</h1>", "text/html");
}
```

**Problem:** Input not encoded. `name = <script>alert(1)</script>` executes JavaScript.

---

### ✅ FIXED CODE (After)

**File:** `Controllers/ProductController.cs`

```csharp
using System.Net;

[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    // HTML-encode the user input to prevent XSS
    var encodedName = WebUtility.HtmlEncode(name ?? string.Empty);
    var html = $"<h1>Hello {encodedName}</h1>";
    
    _logger.LogInformation($"Greet endpoint called for: {name}");
    return Content(html, "text/html; charset=utf-8");
}
```

**Alternative: Return JSON instead of HTML**

```csharp
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    return Ok(new { message = $"Hello {name}" });
}
```

### ✔️ Verification
- [ ] `WebUtility.HtmlEncode()` used
- [ ] Test: `name = <script>alert(1)</script>` → encoded as `&lt;script&gt;`
- [ ] Test: `name = "John"` → displays "Hello John"

---

## VULN-009
## Stored Cross-Site Scripting (XSS) in Comments

**Severity:** HIGH | **CWE:** CWE-79 | **OWASP:** A03:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/CommentController.cs`

```csharp
[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Create(string author, string body)
{
    var c = new Comment
    {
        Author = author,
        Body = body  // Stored without sanitization
    };
    _db.Comments.Add(c);
    _db.SaveChanges();
    return RedirectToAction("Index");
}
```

**File:** `Views/Comments/Index.cshtml`

```razor
@Html.Raw(comment.Body)  <!-- Bypasses encoding! -->
@Html.Raw(comment.Author)
```

**Problem:** Input stored, then rendered with `@Html.Raw()` which bypasses encoding.

---

### ✅ FIXED CODE (After) - Option 1: Use default encoding (Recommended)

**File:** `Views/Comments/Index.cshtml`

```razor
<!-- Use standard Razor encoding (default, SAFE) -->
<div class="comment">
    <p>@comment.Body</p>
    <p>By: @comment.Author</p>
</div>
```

### ✅ FIXED CODE (After) - Option 2: If HTML is required, sanitize input

**File:** `Controllers/CommentController.cs`

First, install HtmlSanitizer NuGet package:
```bash
dotnet add package HtmlSanitizer
```

Then update the controller:

```csharp
using HtmlSanitizer;
using System.Net;

[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Create(string author, string body)
{
    if (string.IsNullOrWhiteSpace(author) || string.IsNullOrWhiteSpace(body))
    {
        ModelState.AddModelError("", "Author and body are required");
        return RedirectToAction("Index");
    }

    // Sanitize HTML if it's required (removes dangerous scripts but allows safe HTML)
    var sanitizer = new HtmlSanitizer();
    var sanitizedBody = sanitizer.Sanitize(body);
    
    // HTML-encode author (no HTML allowed)
    var encodedAuthor = WebUtility.HtmlEncode(author);

    var c = new Comment
    {
        Author = encodedAuthor,
        Body = sanitizedBody
    };
    
    _db.Comments.Add(c);
    _db.SaveChanges();
    
    _logger.LogInformation($"Comment created by {author}");
    return RedirectToAction("Index");
}
```

**File:** `Views/Comments/Index.cshtml` (if using sanitization)

```razor
<div class="comment">
    <p>@Html.Raw(comment.Body)</p>
    <p>By: @comment.Author</p>
</div>
```

### ✔️ Verification
- [ ] `@Html.Raw()` removed from view (use default encoding) OR
- [ ] Input is sanitized before storage
- [ ] Test: Submit `<script>alert(1)</script>` → not executed
- [ ] Test: View comments → no script execution

---

## VULN-012
## Developer Exception Page Enabled in Production

**Severity:** HIGH | **CWE:** CWE-209 | **OWASP:** A05:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Program.cs`

```csharp
if (app.Environment.IsDevelopment() || true)  // || true always enables it!
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Home/Error");
}
```

**Problem:** The `|| true` condition forces developer exception page always on.

---

### ✅ FIXED CODE (After)

**File:** `Program.cs`

```csharp
// Remove || true condition
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    // Production: generic error handling
    app.UseExceptionHandler("/Error");
    app.UseHsts();  // HTTP Strict-Transport-Security
}

// Then other middleware...
app.UseStaticFiles();
app.UseRouting();
```

### ✔️ Verification
- [ ] `|| true` removed
- [ ] In development: detailed error pages shown
- [ ] In production: generic error pages
- [ ] Test: Trigger error in development → shows stack trace
- [ ] Test: Trigger error in production → generic error

---

## VULN-013
## Missing HTTPS Enforcement and HSTS Header

**Severity:** HIGH | **CWE:** CWE-295 | **OWASP:** A05:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Program.cs`

```csharp
app.UseStaticFiles();
app.UseRouting();
// Missing HTTPS middleware!
```

**Problem:** Application serves over HTTP (unencrypted).

---

### ✅ FIXED CODE (After)

**File:** `Program.cs`

```csharp
var app = builder.Build();

// Add HTTPS redirection (HTTP → HTTPS)
app.UseHttpsRedirection();

// Add HSTS header (tells browsers: always use HTTPS)
app.UseHsts();

// Then other middleware...
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
}

app.UseStaticFiles();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
```

### ✔️ Verification
- [ ] `app.UseHttpsRedirection()` added
- [ ] `app.UseHsts()` added
- [ ] Test: HTTP request redirects to HTTPS
- [ ] Test: Response includes `Strict-Transport-Security` header
- [ ] Test: Header value contains `max-age=31536000`

---

## VULN-014
## Insecure Cookie Configuration (Missing Secure Flag)

**Severity:** HIGH | **CWE:** CWE-614 | **OWASP:** A05:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Program.cs`

```csharp
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;  // Allows HTTP!
        // Missing HttpOnly and SameSite flags
    });
```

**Problem:** Cookies can be sent over HTTP and accessed by JavaScript.

---

### ✅ FIXED CODE (After)

**File:** `Program.cs`

```csharp
using Microsoft.AspNetCore.Http;

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.LogoutPath = "/Auth/Logout";
        options.AccessDeniedPath = "/Auth/AccessDenied";
        
        // Security flags for cookies
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;  // HTTPS only
        options.Cookie.HttpOnly = true;                           // Block JS access
        options.Cookie.SameSite = SameSiteMode.Strict;           // CSRF protection
        
        // Expiration settings
        options.ExpireTimeSpan = TimeSpan.FromMinutes(20);
        options.SlidingExpiration = true;  // Extend on each request
        
        // Event handlers for logging
        options.Events.OnValidatePrincipal = async context =>
        {
            _logger.LogInformation($"Cookie validated for user: {context.Principal.Identity.Name}");
            await Task.CompletedTask;
        };
    });
```

### What Each Flag Does

| Flag | Value | Purpose |
|------|-------|---------|
| `SecurePolicy` | `Always` | Send only over HTTPS, never HTTP |
| `HttpOnly` | `true` | Prevent JavaScript from reading cookie |
| `SameSite` | `Strict` | Prevent sending in cross-site requests (CSRF protection) |

### ✔️ Verification
- [ ] `Cookie.SecurePolicy = CookieSecurePolicy.Always`
- [ ] `Cookie.HttpOnly = true`
- [ ] `Cookie.SameSite = SameSiteMode.Strict`
- [ ] Test: Login over HTTPS
- [ ] Test: Cookie has `Secure` flag
- [ ] Test: JavaScript cannot read cookie

---

## VULN-017
## No Protection Against Brute Force / Credential Stuffing

**Severity:** HIGH | **CWE:** CWE-307 | **OWASP:** A07:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AuthController.cs`

```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    var user = _users.Authenticate(username, password);
    if (user == null)
    {
        ModelState.AddModelError("", "Invalid credentials");
        return View();
    }
    // ... sign in
}
```

**Problem:** No rate limiting. Attacker can attempt unlimited login tries.

---

### ✅ FIXED CODE (After)

**File:** `Program.cs` (Add cache for rate limiting)

```csharp
// Add caching for rate limiting
builder.Services.AddStackExchangeRedisCache(options =>
{
    options.Configuration = builder.Configuration.GetConnectionString("Redis");
});

// Or use in-memory cache for development
builder.Services.AddMemoryCache();
```

**File:** `Controllers/AuthController.cs`

```csharp
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using System.Text.Json;

public class AuthController : Controller
{
    private readonly UserService _users;
    private readonly IDistributedCache _cache;
    private readonly ILogger<AuthController> _logger;

    public AuthController(UserService users, IDistributedCache cache, ILogger<AuthController> logger)
    {
        _users = users;
        _cache = cache;
        _logger = logger;
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string username, string password)
    {
        // Rate limiting: 5 attempts per 15 minutes
        var cacheKey = $"login_attempts_{username}";
        var attemptDataJson = await _cache.GetStringAsync(cacheKey);
        
        LoginAttempts attemptData = null;
        if (attemptDataJson != null)
        {
            attemptData = JsonSerializer.Deserialize<LoginAttempts>(attemptDataJson);
        }

        // Check if account is locked
        if (attemptData != null && attemptData.Count >= 5)
        {
            if (DateTime.UtcNow - attemptData.FirstAttempt < TimeSpan.FromMinutes(15))
            {
                _logger.LogWarning($"Rate limit exceeded for user: {username}");
                ModelState.AddModelError("", "Too many login attempts. Try again in 15 minutes.");
                return View();
            }
            else
            {
                // Reset after 15 minutes
                await _cache.RemoveAsync(cacheKey);
                attemptData = null;
            }
        }

        // Attempt login
        var user = _users.Authenticate(username, password);
        
        if (user == null)
        {
            // Failed login attempt
            if (attemptData == null)
            {
                attemptData = new LoginAttempts
                {
                    Count = 1,
                    FirstAttempt = DateTime.UtcNow
                };
            }
            else
            {
                attemptData.Count++;
            }

            // Store in cache
            var json = JsonSerializer.Serialize(attemptData);
            await _cache.SetStringAsync(cacheKey, json, new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(15)
            });

            _logger.LogWarning($"Failed login attempt for user: {username} (attempt {attemptData.Count}/5)");
            
            // Don't reveal whether username exists (generic message)
            ModelState.AddModelError("", "Invalid username or password");
            return View();
        }

        // Successful login - clear attempts
        await _cache.RemoveAsync(cacheKey);
        _logger.LogInformation($"Successful login for user: {user.Username} (ID: {user.Id})");

        // Sign in user
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role)
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
        
        return RedirectToAction("Index", "Dashboard");
    }

    // Helper class for rate limiting
    private class LoginAttempts
    {
        public int Count { get; set; }
        public DateTime FirstAttempt { get; set; }
    }
}
```

### ✔️ Verification
- [ ] Rate limiting: 5 attempts per 15 minutes
- [ ] Failed attempts tracked in cache
- [ ] Generic error messages (don't reveal username)
- [ ] Failed attempts logged
- [ ] Test: 5 failed attempts → locked
- [ ] Test: After 15 minutes → unlocked

---

# PHASE 3: MEDIUM-SEVERITY VULNERABILITIES

---

## VULN-019
## No Anti-Forgery Token Validation in Login

**Severity:** MEDIUM | **CWE:** CWE-352 | **OWASP:** A08:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AuthController.cs`

```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    // Missing [ValidateAntiForgeryToken]!
}
```

---

### ✅ FIXED CODE (After)

**File:** `Controllers/AuthController.cs`

```csharp
[HttpPost]
[ValidateAntiForgeryToken]  // Add this!
public async Task<IActionResult> Login(string username, string password)
{
    // ... login logic
}
```

**File:** `Views/Auth/Login.cshtml`

```razor
<form method="post">
    @Html.AntiForgeryToken()  <!-- Add this hidden field -->
    
    <div class="form-group">
        <label for="username">Username</label>
        <input type="text" name="username" id="username" required />
    </div>
    
    <div class="form-group">
        <label for="password">Password</label>
        <input type="password" name="password" id="password" required />
    </div>
    
    <button type="submit">Login</button>
</form>
```

### ✔️ Verification
- [ ] `[ValidateAntiForgeryToken]` on POST
- [ ] `@Html.AntiForgeryToken()` in form
- [ ] Test: Form from same site → succeeds
- [ ] Test: CSRF from other site → fails

---

## VULN-020
## No Audit Logging of Sensitive Operations

**Severity:** MEDIUM | **CWE:** CWE-778 | **OWASP:** A09:2021

### ❌ VULNERABLE CODE (Before)

**File:** `Controllers/AuthController.cs`

```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    var user = _users.Authenticate(username, password);
    // No logging!
    if (user == null)
        return View();
    // ...
}
```

---

### ✅ FIXED CODE (After)

**File:** `Controllers/AuthController.cs`

```csharp
using Microsoft.Extensions.Logging;

public class AuthController : Controller
{
    private readonly UserService _users;
    private readonly ILogger<AuthController> _logger;  // Add logging

    public AuthController(UserService users, ILogger<AuthController> logger)
    {
        _users = users;
        _logger = logger;
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string username, string password)
    {
        // Log login attempt
        _logger.LogInformation($"Login attempt for user: {username}");

        var user = _users.Authenticate(username, password);
        
        if (user == null)
        {
            _logger.LogWarning($"Failed login for user: {username}");
            ModelState.AddModelError("", "Invalid credentials");
            return View();
        }

        // Log successful login
        _logger.LogInformation($"Successful login for user: {user.Username} (ID: {user.Id}, IP: {HttpContext.Connection.RemoteIpAddress})");

        // Sign in
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role)
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
        
        return RedirectToAction("Index", "Dashboard");
    }

    [HttpGet]
    public async Task<IActionResult> Logout()
    {
        var username = User?.Identity?.Name ?? "unknown";
        _logger.LogInformation($"User logout: {username}");
        
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction("Login");
    }
}
```

**File:** `Controllers/AdminController.cs` (Add logging to sensitive operations)

```csharp
[Authorize]
[HttpPost("/api/transfer")]
public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
{
    var currentUserId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
    
    if (currentUserId != fromUserId)
    {
        _logger.LogWarning($"Unauthorized transfer attempt: User {currentUserId} tried to transfer from account {fromUserId}");
        return Forbid();
    }

    // Log transfer initiation
    _logger.LogInformation($"Transfer initiated: {currentUserId} -> {toUserId}, Amount: {amount}");

    // ... transfer logic
    
    // Log success
    _logger.LogInformation($"Transfer completed: {fromUserId} -> {toUserId}, Amount: {amount}");
    
    return Ok(...);
}
```

### ✔️ Verification
- [ ] ILogger<T> injected in controllers
- [ ] Login attempts logged
- [ ] Failed logins logged
- [ ] Sensitive operations logged
- [ ] Test: Check logs for authentication events

---

## VULN-016
## Potentially Vulnerable Newtonsoft.Json Package

**Severity:** MEDIUM | **CWE:** CWE-1035 | **OWASP:** A06:2021

### ❌ VULNERABLE CODE (Before)

**File:** `OWASPDotNetLab.csproj`

```xml
<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
```

---

### ✅ FIXED CODE (After) - Option 1: Migrate to System.Text.Json (Recommended)

Remove Newtonsoft.Json and use built-in System.Text.Json:

**File:** `OWASPDotNetLab.csproj`

```xml
<!-- Remove this line: -->
<!-- <PackageReference Include="Newtonsoft.Json" Version="13.0.3" /> -->
```

**File:** Update any code using Newtonsoft

```csharp
// Old (Newtonsoft):
// using Newtonsoft.Json;
// var obj = JsonConvert.DeserializeObject<T>(json);

// New (System.Text.Json - built-in):
using System.Text.Json;

var options = new JsonSerializerOptions();
var obj = JsonSerializer.Deserialize<T>(json, options);
```

### ✅ FIXED CODE (After) - Option 2: Update Newtonsoft.Json

**File:** `OWASPDotNetLab.csproj`

```xml
<PackageReference Include="Newtonsoft.Json" Version="13.0.3+" />
```

Then run:
```bash
dotnet restore
```

### ✔️ Verification
- [ ] `dotnet list package --vulnerable` shows no issues
- [ ] Build succeeds
- [ ] Application runs normally

---

## VULN-018
## No Multi-Factor Authentication (MFA) Support

**Severity:** MEDIUM | **CWE:** CWE-308 | **OWASP:** A07:2021

### Note
MFA implementation requires significant refactoring beyond scope of this document. Document the requirement for future work.

### 📝 Implementation Plan (For Future)

```markdown
# Future Enhancement: Multi-Factor Authentication (VULN-018)

## Steps:
1. Install QRCoder NuGet package
2. Migrate to ASP.NET Identity
3. Add MFA enrollment endpoint
4. Add TOTP verification during login
5. Add backup codes for account recovery

## Estimated Effort: 2-3 weeks
```

---

# SUMMARY & QUICK REFERENCE

## File Changes Required

| File | Vulnerabilities | Changes |
|------|-----------------|---------|
| `appsettings.json` | VULN-004, VULN-006 | Remove secrets, use placeholders |
| `Program.cs` | VULN-004, VULN-012, VULN-013, VULN-014, VULN-017 | Add middleware, auth config |
| `Controllers/AdminController.cs` | VULN-001, VULN-002, VULN-015, VULN-020 | Add auth, ownership checks, logging |
| `Controllers/AuthController.cs` | VULN-003, VULN-017, VULN-019, VULN-020 | Add DTO, rate limit, CSRF, logging |
| `Controllers/ProductController.cs` | VULN-007, VULN-008 | Replace SQL injection, encode output |
| `Controllers/UploadController.cs` | VULN-011 | Add file validation |
| `Controllers/SSRFController.cs` | VULN-010 | Add URL/IP validation |
| `Controllers/CommentController.cs` | VULN-009 | Add sanitization |
| `Services/UserService.cs` | VULN-005 | Add password hashing |
| `Views/Comments/Index.cshtml` | VULN-009 | Remove @Html.Raw() |
| `Views/Auth/Login.cshtml` | VULN-019 | Add CSRF token |
| `Models/RegisterRequest.cs` | VULN-003 | NEW: DTO |
| `OWASPDotNetLab.csproj` | VULN-016 | Update Newtonsoft.Json |

---

**Report Generated:** 2026-06-26  
**Total Vulnerabilities:** 20  
**Implementation Time:** 3 weeks  
**Status:** Ready for Implementation
