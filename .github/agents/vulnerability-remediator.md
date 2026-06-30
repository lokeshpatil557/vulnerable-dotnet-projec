# SECURE REMEDIATION REPORT
## OWASPDotNetLab - Detailed Remediation Roadmap

**Date:** 2026-06-26  
**Based On:** SECURITY_ASSESSMENT_REPORT.md  
**Status:** Remediation Plan (Ready for Implementation)  
**Total Vulnerabilities to Fix:** 20  

---

## Executive Summary

This document provides a **detailed, step-by-step remediation plan** for all 20 vulnerabilities identified in the security assessment. The plan is organized by:
- **Priority Phase** (Critical → High → Medium)
- **Affected Files** (with exact line numbers)
- **Required Code Changes** (with before/after examples)
- **Implementation Order** (dependencies considered)
- **Verification Steps** (how to confirm the fix)

**DO NOT implement changes yet — this is a planning document to guide the implementation.**

---

## Remediation Status Summary

| Phase | Priority | Count | Status | Est. Time |
|-------|----------|-------|--------|-----------|
| **Phase 1** | CRITICAL | 7 | Not Started | 48 hours |
| **Phase 2** | HIGH | 8 | Not Started | 1 week |
| **Phase 3** | MEDIUM | 5 | Not Started | 2 weeks |
| **TOTAL** | ALL | 20 | Not Started | 3 weeks |

---

# PHASE 1: CRITICAL VULNERABILITIES (48 Hours)

**These must be fixed immediately — they represent the highest security risk.**

---

## VULN-004: Hardcoded API Keys and Secrets

**Severity:** CRITICAL  
**CWE ID:** CWE-798  
**OWASP:** A02:2021 - Cryptographic Failures  
**Affected File:** `appsettings.json`  
**Affected File:** `Program.cs`  

### Current Issue
```json
// appsettings.json - VULNERABLE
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
```

### Remediation Steps

#### Step 1: Remove Secrets from appsettings.json
Replace hardcoded values with environment variable placeholders:

**File:** `appsettings.json`

**Changes:**
- Remove all API keys, JWT secrets, and admin credentials
- Replace with environment variable references
- Use `${VARIABLE_NAME}` or leave empty for env-variable binding

**New Content:**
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

#### Step 2: Create Secrets Template File
Create `.github/SECRETS_TEMPLATE.json` as documentation (no actual secrets):

**File:** `.github/SECRETS_TEMPLATE.json` (NEW)

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=...;Database=...;User Id=...;Password=...;",
    "InMemoryDb": "UseInMemoryDatabase"
  },
  "ApiKeys": {
    "StripeApiKey": "sk_live_...",
    "GoogleMapsKey": "AIzaSy...",
    "SendGridKey": "SG..."
  },
  "JwtSettings": {
    "Secret": "your-256-bit-secret-key-here",
    "Issuer": "https://owasp-lab.local",
    "Audience": "owasp-lab-users"
  },
  "AdminCredentials": {
    "Username": "admin-username",
    "Password": "strong-password"
  }
}
```

#### Step 3: Update Program.cs to Load Secrets
**File:** `Program.cs` (Lines 6-14)

**Current Code:**
```csharp
const string ApiKey = "SUPER_SECRET_API_KEY";
const string JwtSecret = "HARDCODED_JWT_SECRET";
```

**New Code:**
```csharp
// REMOVED - Do not hardcode secrets

// Secrets are now loaded from:
// 1. Environment variables (production)
// 2. User secrets (development)
// 3. Azure Key Vault (production)
```

**Add to Program.cs (after `var builder = WebApplication.CreateBuilder(args);`):**
```csharp
// Load user secrets for development
builder.Configuration.AddUserSecrets<Program>();

// Load environment variables
builder.Configuration.AddEnvironmentVariables();

// Optional: Add Azure Key Vault for production
// if (!app.Environment.IsDevelopment())
// {
//     var kvUri = new Uri(builder.Configuration["KeyVault:VaultUri"]);
//     builder.Configuration.AddAzureKeyVault(kvUri, new DefaultAzureCredential());
// }
```

#### Step 4: Setup Local Development Secrets
**Command (Run in project directory):**
```bash
# Initialize user secrets (one-time)
dotnet user-secrets init

# Set each secret for development
dotnet user-secrets set "ApiKeys:StripeApiKey" "sk_live_..."
dotnet user-secrets set "ApiKeys:GoogleMapsKey" "AIzaSy..."
dotnet user-secrets set "ApiKeys:SendGridKey" "SG..."
dotnet user-secrets set "JwtSettings:Secret" "your-256-bit-secret"
dotnet user-secrets set "AdminCredentials:Username" "admin"
dotnet user-secrets set "AdminCredentials:Password" "dev-password"
dotnet user-secrets set "ConnectionStrings:DefaultConnection" "..."
```

#### Step 5: Setup Environment Variables (Production)
Set these as environment variables in your deployment platform:
```
API_KEYS__STRIPE_API_KEY = sk_live_...
API_KEYS__GOOGLE_MAPS_KEY = AIzaSy...
API_KEYS__SENDGRID_KEY = SG...
JWT_SETTINGS__SECRET = your-256-bit-secret
ADMIN_CREDENTIALS__USERNAME = admin
ADMIN_CREDENTIALS__PASSWORD = strong-password
DATABASE_CONNECTION_STRING = Server=...;
```

### Verification
- [ ] No hardcoded secrets remain in `appsettings.json`
- [ ] `Program.cs` loads secrets from environment/user-secrets
- [ ] Local development works with user-secrets
- [ ] `.github/SECRETS_TEMPLATE.json` created (no real secrets)
- [ ] `appsettings.json` is safe to commit to git

---

## VULN-006: Hardcoded Database Connection String

**Severity:** CRITICAL  
**CWE ID:** CWE-798  
**OWASP:** A02:2021 - Cryptographic Failures  
**Affected File:** `appsettings.json`  

### Current Issue
```json
"ConnectionStrings": {
  "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=OWASPDotNetLab;Trusted_Connection=True;MultipleActiveResultSets=true;Password=SuperSecretPassword123!;User Id=sa;",
  "InMemoryDb": "UseInMemoryDatabase"
}
```

### Remediation
**Already addressed in VULN-004 above.** Update the connection string line to:
```json
"ConnectionStrings": {
  "DefaultConnection": "${DATABASE_CONNECTION_STRING}",
  "InMemoryDb": "UseInMemoryDatabase"
}
```

---

## VULN-001: Missing Authorization on Admin Index

**Severity:** CRITICAL  
**CWE ID:** CWE-862  
**OWASP:** A01:2021 - Broken Access Control  
**Affected File:** `Controllers/AdminController.cs`  
**Line Number:** 20-26  

### Current Issue
```csharp
public IActionResult Index()
{
    var users = _db.Users.ToList();
    return View(users);
}
```

### Remediation
**File:** `Controllers/AdminController.cs`

**Add `[Authorize(Roles = "ADMIN")]` attribute:**
```csharp
[Authorize(Roles = "ADMIN")]
public IActionResult Index()
{
    var users = _db.Users.ToList();
    return View(users);
}
```

### Verification
- [ ] `[Authorize(Roles = "ADMIN")]` attribute added to `Index()` method
- [ ] Non-admin users receive 403 Forbidden when accessing `/Admin/Index`
- [ ] Admin users can access the page

---

## VULN-002: Unauthorized Money Transfer Without Ownership Verification

**Severity:** CRITICAL  
**CWE ID:** CWE-639  
**OWASP:** A01:2021 - Broken Access Control  
**Affected File:** `Controllers/AdminController.cs`  
**Line Number:** 40-60  

### Current Issue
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

### Remediation
**File:** `Controllers/AdminController.cs`

**Changes:**
1. Add `[Authorize]` attribute
2. Add ownership verification
3. Add input validation
4. Add logging (from VULN-020)

```csharp
[Authorize]
[HttpPost("/api/transfer")]
public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
{
    // 1. Verify current user owns the "from" account
    var currentUserIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
    if (currentUserIdClaim == null || !int.TryParse(currentUserIdClaim.Value, out var currentUserId))
        return Unauthorized();

    if (currentUserId != fromUserId)
    {
        _logger.LogWarning($"Unauthorized transfer attempt: User {currentUserId} tried to transfer from account {fromUserId}");
        return Forbid();
    }

    // 2. Validate inputs
    if (amount <= 0)
        return BadRequest("Amount must be greater than zero");

    // 3. Get accounts
    var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
    var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);

    if (from == null || to == null)
        return BadRequest("Invalid accounts");

    // 4. Validate balance
    if (from.Balance < amount)
        return BadRequest("Insufficient balance");

    // 5. Log the transfer
    _logger.LogInformation($"Transfer initiated: User {from.Username} (ID: {fromUserId}) transferring {amount} to {to.Username} (ID: {toUserId})");

    // 6. Execute transfer
    from.Balance -= amount;
    to.Balance   += amount;
    _db.SaveChanges();

    // 7. Log success
    _logger.LogInformation($"Transfer completed: {fromUserId} -> {toUserId}, Amount: {amount}");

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

**Required Additions to Class:**
- Add `using System.Security.Claims;` at top of file
- Add `ILogger<AdminController> _logger` to constructor

### Verification
- [ ] `[Authorize]` attribute added
- [ ] Ownership verification in place (compares current user to fromUserId)
- [ ] Input validation added (amount > 0, sufficient balance)
- [ ] Logging added
- [ ] Unauthorized transfers return Forbid()
- [ ] Authorized transfers execute successfully

---

## VULN-003: Mass Assignment Vulnerability in User Registration

**Severity:** CRITICAL  
**CWE ID:** CWE-915  
**OWASP:** A01:2021 - Broken Access Control (Privilege Escalation)  
**Affected File:** `Controllers/AuthController.cs`  
**Line Number:** 84-96  

### Current Issue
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

### Remediation
**Files to Create/Modify:**
1. Create new `RegisterRequest` DTO class
2. Update `Register()` method to use the DTO

**Step 1: Create RegisterRequest DTO**
**File:** `Models/RegisterRequest.cs` (NEW)

```csharp
namespace OWASPDotNetLab.Models
{
    /// <summary>
    /// DTO for user registration - only accepts safe properties.
    /// Prevents mass assignment attacks.
    /// </summary>
    public class RegisterRequest
    {
        public string Username { get; set; }
        public string Password { get; set; }
        // NOTE: Role, Balance, Id are NOT included to prevent escalation
    }
}
```

**Step 2: Update Register Method**
**File:** `Controllers/AuthController.cs`

**Replace the Register method:**
```csharp
[HttpPost]
[ValidateAntiForgeryToken]  // Add CSRF protection (VULN-019)
public IActionResult Register([FromBody] RegisterRequest request)
{
    if (!ModelState.IsValid)
        return BadRequest(ModelState);

    // Validate input
    if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        return BadRequest("Username and password are required");

    if (request.Username.Length < 3 || request.Password.Length < 6)
        return BadRequest("Username must be at least 3 characters, password at least 6");

    // Create user with safe, hardcoded values
    var user = new User
    {
        Username = request.Username,
        Password = request.Password,
        Role = "USER",      // Hard-coded on server side
        Balance = 0         // Hard-coded to zero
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
        return BadRequest("Registration failed");
    }
}
```

### Verification
- [ ] `RegisterRequest` DTO created in `Models/` folder
- [ ] DTO only has `Username` and `Password` properties
- [ ] `Register()` method accepts `RegisterRequest` (not `User`)
- [ ] New users created with `Role = "USER"` and `Balance = 0`
- [ ] Response does NOT include role or balance
- [ ] Attempting to set role/balance via JSON is ignored

---

## VULN-007: SQL Injection via FromSqlRaw Concatenation

**Severity:** CRITICAL  
**CWE ID:** CWE-89  
**OWASP:** A03:2021 - Injection  
**Affected File:** `Services/ProductService.cs`  
**Line Number:** 27-32  

### Current Issue
```csharp
public List<Product> Search(string q)
{
    var sql = "SELECT * FROM Products WHERE Name LIKE '%" + q + "%'";
    return _db.Products.FromSqlRaw(sql).ToList();
}
```

### Remediation
**File:** `Services/ProductService.cs`

**Replace the entire Search method with LINQ:**
```csharp
public List<Product> Search(string q)
{
    // Use LINQ-to-Entities instead of raw SQL
    // This automatically parameterizes the query and prevents SQL injection
    
    if (string.IsNullOrWhiteSpace(q))
    {
        return _db.Products.ToList();
    }

    return _db.Products
        .Where(p => p.Name.Contains(q))
        .ToList();
}
```

**Alternative if LINQ cannot be used:**
```csharp
// If LINQ is not sufficient, use FromSqlInterpolated (parameterized)
public List<Product> Search(string q)
{
    var searchTerm = "%" + q + "%";
    return _db.Products
        .FromSqlInterpolated($"SELECT * FROM Products WHERE Name LIKE {searchTerm}")
        .ToList();
}
```

### Verification
- [ ] No string concatenation in SQL queries
- [ ] Using LINQ-to-Entities (preferred) OR
- [ ] Using `FromSqlInterpolated` with interpolated strings (parameterized)
- [ ] SQL injection test: `q = ' OR 1=1 --` returns no results (not all products)
- [ ] Normal searches still work: `q = "Product"` returns matching products

---

## VULN-010: Server-Side Request Forgery (SSRF) in Fetch Endpoint

**Severity:** CRITICAL  
**CWE ID:** CWE-918  
**OWASP:** A10:2021 - Server-Side Request Forgery  
**Affected File:** `Controllers/SSRFController.cs`  
**Line Number:** 25-35  

### Current Issue
```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    if (string.IsNullOrWhiteSpace(url))
        return BadRequest("url is required");

    var client = _http.CreateClient();
    var result = await client.GetStringAsync(url);
    return Content(result, "text/plain");
}
```

### Remediation
**File:** `Controllers/SSRFController.cs`

**Replace entire method:**
```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    if (string.IsNullOrWhiteSpace(url))
        return BadRequest("url is required");

    // 1. Validate URL format
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        return BadRequest("Invalid URL format");

    // 2. Only allow HTTPS
    if (uri.Scheme != Uri.UriSchemeHttps)
        return BadRequest("Only HTTPS URLs are allowed");

    // 3. Resolve DNS and check for private IPs
    try
    {
        var addresses = await System.Net.Dns.GetHostAddressesAsync(uri.Host);
        if (addresses.Length == 0)
            return BadRequest("Host could not be resolved");

        foreach (var address in addresses)
        {
            if (IsPrivateIpAddress(address))
                return BadRequest("Internal network access is not allowed");
        }
    }
    catch (Exception ex)
    {
        _logger.LogWarning($"DNS resolution failed for {uri.Host}: {ex.Message}");
        return BadRequest("Could not resolve hostname");
    }

    // 4. Block dangerous hosts
    var host = uri.Host.ToLower();
    if (host == "localhost" || host == "127.0.0.1" || host == "0.0.0.0" || host == "169.254.169.254")
        return BadRequest("This host is not allowed");

    // 5. Make request with security limits
    var client = _http.CreateClient();
    client.Timeout = TimeSpan.FromSeconds(5);  // 5 second timeout

    try
    {
        using var response = await client.GetAsync(url);

        // 6. Check response size
        if (response.Content.Headers.ContentLength.HasValue && response.Content.Headers.ContentLength > 1_000_000)
            return BadRequest("Response too large (max 1 MB)");

        var result = await response.Content.ReadAsStringAsync();
        return Content(result, "text/plain");
    }
    catch (TaskCanceledException)
    {
        return BadRequest("Request timeout");
    }
    catch (Exception ex)
    {
        _logger.LogError($"Fetch request failed for {url}: {ex.Message}");
        return BadRequest("Request failed");
    }
}

private bool IsPrivateIpAddress(System.Net.IPAddress ip)
{
    var bytes = ip.GetAddressBytes();
    
    // Check for private ranges:
    // 10.0.0.0/8
    if (bytes[0] == 10)
        return true;
    
    // 172.16.0.0/12
    if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
        return true;
    
    // 192.168.0.0/16
    if (bytes[0] == 192 && bytes[1] == 168)
        return true;

    return false;
}
```

**Required Additions:**
- Add `using System.Net;` at top
- Add `ILogger<SSRFController> _logger` to constructor

### Verification
- [ ] URL validation implemented (must be absolute, HTTPS only)
- [ ] Private IP ranges blocked (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- [ ] Dangerous hosts blocked (localhost, 127.0.0.1, 169.254.169.254)
- [ ] Request timeout set to 5 seconds
- [ ] Response size limited to 1 MB
- [ ] Test: `url = http://localhost:5000` returns error
- [ ] Test: `url = http://169.254.169.254` returns error
- [ ] Test: Valid HTTPS URL works

---

## VULN-011: Unrestricted File Upload with Arbitrary File Type and Name

**Severity:** CRITICAL  
**CWE ID:** CWE-434  
**OWASP:** A04:2021 - Insecure Design / A05: Security Misconfiguration  
**Affected File:** `Controllers/UploadController.cs`  
**Line Number:** 27-47  

### Current Issue
```csharp
[HttpPost("/upload")]
public IActionResult Upload(IFormFile file)
{
    if (file == null || file.Length == 0)
        return BadRequest("No file uploaded");

    var uploads = Path.Combine(_env.WebRootPath, "uploads");
    if (!Directory.Exists(uploads))
        Directory.CreateDirectory(uploads);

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
        url  = "/uploads/" + fileName
    });
}
```

### Remediation
**File:** `Controllers/UploadController.cs`

**Replace entire method:**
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
        return BadRequest($"File exceeds maximum size of {MaxFileSize / 1024 / 1024} MB");

    // 2. Validate extension (case-insensitive)
    var extension = Path.GetExtension(file.FileName).ToLowerInvariant();
    if (!AllowedExtensions.Contains(extension))
        return BadRequest($"File type '{extension}' is not allowed. Allowed types: {string.Join(", ", AllowedExtensions)}");

    // 3. Validate MIME type
    var allowedMimeTypes = new[] 
    { 
        "image/jpeg", 
        "image/png", 
        "image/gif", 
        "application/pdf" 
    };
    
    if (!allowedMimeTypes.Contains(file.ContentType?.ToLower() ?? ""))
        return BadRequest($"Invalid file type. Content-Type: {file.ContentType}");

    // 4. Generate safe filename (ignore user input)
    var fileName = $"{Guid.NewGuid()}{extension}";
    
    // 5. Ensure safe path
    var uploadsDirectory = Path.Combine(_env.WebRootPath, "uploads");
    if (!Directory.Exists(uploadsDirectory))
        Directory.CreateDirectory(uploadsDirectory);

    var fullPath = Path.Combine(uploadsDirectory, fileName);
    
    // 6. Prevent directory traversal
    var fullPathResolved = Path.GetFullPath(fullPath);
    var uploadsPathResolved = Path.GetFullPath(uploadsDirectory);
    
    if (!fullPathResolved.StartsWith(uploadsPathResolved))
        return BadRequest("Invalid file path");

    // 7. Save file
    try
    {
        using (var stream = new FileStream(fullPath, FileMode.Create))
        {
            file.CopyTo(stream);
        }

        _logger.LogInformation($"File uploaded: {fileName} ({file.Length} bytes) by user {User?.Identity?.Name}");

        return Ok(new
        {
            success = true,
            fileName = fileName,  // Generated name, not user input
            size = file.Length,
            url = $"/uploads/{fileName}"
        });
    }
    catch (Exception ex)
    {
        _logger.LogError($"File upload failed: {ex.Message}");
        return StatusCode(500, "File upload failed");
    }
}
```

**Required Additions:**
- Add `ILogger<UploadController> _logger` to constructor

### Configuration
**File:** `Program.cs`

Ensure static files in uploads are not executed:
```csharp
// In Program.cs, before app.MapControllerRoute
var uploadPath = Path.Combine("wwwroot", "uploads");
if (!Directory.Exists(uploadPath))
    Directory.CreateDirectory(uploadPath);

// Configure to not serve executable files from uploads
app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(Path.Combine(Directory.GetCurrentDirectory(), "wwwroot")),
    RequestPath = "",
    OnPrepareResponse = ctx =>
    {
        // Block access to certain file types
        if (ctx.File.Name.EndsWith(".exe") || 
            ctx.File.Name.EndsWith(".dll") || 
            ctx.File.Name.EndsWith(".aspx"))
        {
            ctx.Context.Response.StatusCode = 403;
        }
    }
});
```

### Verification
- [ ] File extension whitelist implemented (only .jpg, .png, .gif, .pdf)
- [ ] File MIME type validated
- [ ] File size limit enforced (5 MB)
- [ ] Random filenames generated (not user input)
- [ ] Directory traversal prevented (path validation)
- [ ] Test: Upload .exe file → rejected
- [ ] Test: Upload .aspx file → rejected
- [ ] Test: Upload image file → accepted with safe filename
- [ ] Test: Filename with `../../` → rejected

---

## VULN-015: Exposure of Sensitive Configuration via API Endpoint

**Severity:** CRITICAL  
**CWE ID:** CWE-200  
**OWASP:** A05:2021 - Security Misconfiguration  
**Affected File:** `Controllers/AdminController.cs`  
**Line Number:** 32-39  

### Current Issue
```csharp
[HttpGet("/api/config")]
public IActionResult Config()
{
    return Ok(_config.AsEnumerable());
}
```

### Remediation
**Option 1: Remove the endpoint entirely (RECOMMENDED)**

Delete the entire `Config()` method from `AdminController.cs`.

**Option 2: If config endpoint is needed for admin purposes**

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
        // NEVER include secrets, API keys, connection strings, passwords
    });
}
```

### Verification
- [ ] `/api/config` endpoint removed OR
- [ ] Config endpoint requires `[Authorize(Roles = "ADMIN")]` AND
- [ ] Only non-sensitive data returned
- [ ] No secrets in response
- [ ] Test: Unauthenticated user cannot access endpoint (404 or 403)
- [ ] Test: Authenticated non-admin user cannot access (403 Forbidden)

---

## VULN-005: Plaintext Password Storage and Comparison

**Severity:** CRITICAL  
**CWE ID:** CWE-256  
**OWASP:** A02:2021 - Cryptographic Failures  
**Affected Files:** `Services/UserService.cs`  
**Line Number:** 22-26, and `Create()` method  

### Current Issue
```csharp
public User Authenticate(string username, string password)
{
    return _db.Users.FirstOrDefault(u => u.Username == username && u.Password == password);
}

public User Create(User user)
{
    _db.Users.Add(user);
    _db.SaveChanges();
    return user;
}
```

### Remediation
**File:** `Services/UserService.cs`

**Step 1: Add PasswordHasher**
```csharp
using Microsoft.AspNetCore.Identity;

public class UserService
{
    private readonly AppDbContext _db;
    private readonly PasswordHasher<User> _hasher = new();
    private readonly ILogger<UserService> _logger;

    public UserService(AppDbContext db, ILogger<UserService> logger)
    {
        _db = db;
        _logger = logger;
    }
```

**Step 2: Update Authenticate method**
```csharp
public User Authenticate(string username, string password)
{
    var user = _db.Users.FirstOrDefault(u => u.Username == username);
    if (user == null)
    {
        _logger.LogWarning($"Login attempt for non-existent user: {username}");
        return null;
    }

    // Verify hashed password
    var verificationResult = _hasher.VerifyHashedPassword(user, user.Password, password);
    
    if (verificationResult == PasswordVerificationResult.Failed)
    {
        _logger.LogWarning($"Failed login attempt for user: {username}");
        return null;
    }

    _logger.LogInformation($"Successful login for user: {username}");
    return user;
}
```

**Step 3: Update Create method**
```csharp
public User Create(User user)
{
    // Hash password before storing
    if (!string.IsNullOrEmpty(user.Password))
    {
        user.Password = _hasher.HashPassword(user, user.Password);
    }

    _db.Users.Add(user);
    _db.SaveChanges();
    return user;
}
```

**Step 4: Update GetById and GetAll (if they return Password field)**
```csharp
public User GetById(int id)
{
    var user = _db.Users.FirstOrDefault(u => u.Id == id);
    if (user != null)
    {
        // Don't return hashed password to callers
        user.Password = null;
    }
    return user;
}

public List<User> GetAll()
{
    var users = _db.Users.ToList();
    foreach (var user in users)
    {
        // Don't return hashed passwords
        user.Password = null;
    }
    return users;
}
```

### Verification
- [ ] `PasswordHasher<User>` used for hashing
- [ ] `Authenticate()` uses `VerifyHashedPassword()`
- [ ] `Create()` hashes password before storage
- [ ] Existing plaintext passwords cannot be used (need to be rehashed or reset)
- [ ] Test: Login with correct password → succeeds
- [ ] Test: Login with incorrect password → fails
- [ ] Test: Database shows hashed password (e.g., `AQAAAAEAAYagAAAAEL...`), not plaintext

---

# PHASE 2: HIGH-SEVERITY VULNERABILITIES (1 Week)

**These are important but not as immediately critical as Phase 1.**

---

## VULN-008: Reflected Cross-Site Scripting (XSS) in Greet Endpoint

**Severity:** HIGH  
**CWE ID:** CWE-79  
**OWASP:** A03:2021 - Injection  
**Affected File:** `Controllers/ProductController.cs`  
**Line Number:** 34-40  

### Current Issue
```csharp
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    return Content("<h1>Hello " + name + "</h1>", "text/html");
}
```

### Remediation
**File:** `Controllers/ProductController.cs`

**Replace method:**
```csharp
[HttpGet("/api/greet")]
public IActionResult Greet(string name)
{
    // HTML-encode the user input to prevent XSS
    var encodedName = System.Net.WebUtility.HtmlEncode(name ?? string.Empty);
    var html = $"<h1>Hello {encodedName}</h1>";
    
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

### Verification
- [ ] User input is HTML-encoded before inclusion in HTML response
- [ ] Test: `name = <script>alert(1)</script>` returns encoded version
- [ ] Test: `name = "John"` displays "Hello John" without script execution

---

## VULN-009: Stored Cross-Site Scripting (XSS) in Comments

**Severity:** HIGH  
**CWE ID:** CWE-79  
**OWASP:** A03:2021 - Injection  
**Affected Files:** 
- `Controllers/CommentController.cs` (line 24-34)
- `Views/Comments/Index.cshtml` (uses @Html.Raw)  

### Current Issue
**Controller:**
```csharp
[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Create(string author, string body)
{
    var c = new Comment
    {
        Author = author,
        Body   = body
    };
    _db.Comments.Add(c);
    _db.SaveChanges();
    return RedirectToAction("Index");
}
```

**View (Comments/Index.cshtml):**
```razor
@Html.Raw(comment.Body)
@Html.Raw(comment.Author)
```

### Remediation
**Option 1: Use default Razor encoding (RECOMMENDED)**

**File:** `Views/Comments/Index.cshtml`

**Change from:**
```razor
@Html.Raw(comment.Body)
@Html.Raw(comment.Author)
```

**Change to:**
```razor
<!-- Default Razor encoding automatically escapes HTML -->
<p>@comment.Body</p>
<p>By: @comment.Author</p>
```

**Option 2: If HTML in comments is required, sanitize input**

**File:** `Controllers/CommentController.cs`

```csharp
using HtmlSanitizer;  // Install NuGet: HtmlSanitizer

[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Create(string author, string body)
{
    // Sanitize HTML if it's allowed
    var sanitizer = new HtmlSanitizer();
    var sanitizedBody = sanitizer.Sanitize(body);
    
    // HTML-encode author (doesn't need HTML)
    var encodedAuthor = System.Net.WebUtility.HtmlEncode(author);

    var c = new Comment
    {
        Author = encodedAuthor,
        Body = sanitizedBody
    };
    
    _db.Comments.Add(c);
    _db.SaveChanges();
    return RedirectToAction("Index");
}
```

**Then in view:**
```razor
<p>@Html.Raw(comment.Body)</p>
<p>By: @comment.Author</p>
```

### Verification
- [ ] `@Html.Raw()` removed from view (use default encoding)
- [ ] OR HTML is sanitized before storage
- [ ] Test: Submit comment with `<script>alert(1)</script>` → not executed
- [ ] Test: View comments page → no script execution

---

## VULN-012: Developer Exception Page Enabled in Production

**Severity:** HIGH  
**CWE ID:** CWE-209  
**OWASP:** A05:2021 - Security Misconfiguration  
**Affected File:** `Program.cs`  
**Line Number:** 45-51  

### Current Issue
```csharp
if (app.Environment.IsDevelopment() || true)  // || true always enables it
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Home/Error");
}
```

### Remediation
**File:** `Program.cs`

**Remove `|| true` condition:**
```csharp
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
```

### Verification
- [ ] `|| true` removed from condition
- [ ] In development: detailed error pages shown
- [ ] In production: generic error pages shown
- [ ] Test: Trigger an error in production → generic error page (no stack trace)

---

## VULN-013: Missing HTTPS Enforcement and HSTS Header

**Severity:** HIGH  
**CWE ID:** CWE-295  
**OWASP:** A05:2021 - Security Misconfiguration  
**Affected File:** `Program.cs`  
**Line Number:** 52-57  

### Current Issue
No HTTPS redirection or HSTS header middleware.

### Remediation
**File:** `Program.cs`

**Add middleware (after `var app = builder.Build();`):**
```csharp
var app = builder.Build();

// Add HTTPS redirection (redirects HTTP → HTTPS)
app.UseHttpsRedirection();

// Add HSTS header (tells browsers to always use HTTPS)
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
```

**Configure HSTS (optional, in appsettings.json):**
```json
"HttpsOptions": {
  "MaxAge": "31536000",      // 1 year
  "IncludeSubDomains": true,
  "Preload": true
}
```

### Verification
- [ ] `app.UseHttpsRedirection()` added
- [ ] `app.UseHsts()` added
- [ ] Test: HTTP request redirects to HTTPS
- [ ] Test: Response includes `Strict-Transport-Security` header
- [ ] Test: Header value is `max-age=31536000`

---

## VULN-014: Insecure Cookie Configuration (Missing Secure Flag)

**Severity:** HIGH  
**CWE ID:** CWE-614  
**OWASP:** A05:2021 - Security Misconfiguration  
**Affected File:** `Program.cs`  
**Line Number:** 32-37  

### Current Issue
```csharp
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;  // Allows HTTP!
        // Missing HttpOnly and SameSite
    });
```

### Remediation
**File:** `Program.cs`

**Update cookie configuration:**
```csharp
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.LogoutPath = "/Auth/Logout";
        
        // Security flags
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;  // HTTPS only
        options.Cookie.HttpOnly = true;  // Block JavaScript access
        options.Cookie.SameSite = SameSiteMode.Strict;  // CSRF protection
        
        // Expiration
        options.ExpireTimeSpan = TimeSpan.FromMinutes(20);
        options.SlidingExpiration = true;  // Extend expiry on each request
    });
```

### Verification
- [ ] `Cookie.SecurePolicy = CookieSecurePolicy.Always`
- [ ] `Cookie.HttpOnly = true`
- [ ] `Cookie.SameSite = SameSiteMode.Strict`
- [ ] Test: Login over HTTPS → cookie has Secure flag
- [ ] Test: JavaScript cannot read cookie (`document.cookie` is empty)
- [ ] Test: CSRF requests don't send cookie

---

## VULN-017: No Protection Against Brute Force / Credential Stuffing

**Severity:** HIGH  
**CWE ID:** CWE-307  
**OWASP:** A07:2021 - Identification and Authentication Failures  
**Affected File:** `Controllers/AuthController.cs`  
**Line Number:** 34-49  

### Current Issue
No rate limiting, no account lockout, no failed login logging.

### Remediation
**File:** `Program.cs`

**Step 1: Add distributed cache for rate limiting**
```csharp
builder.Services.AddStackExchangeRedisCache(options =>
{
    options.Configuration = builder.Configuration.GetConnectionString("Redis");
});

// Or use in-memory cache for development
builder.Services.AddMemoryCache();
```

**File:** `Controllers/AuthController.cs`

**Step 2: Update Login method with rate limiting**
```csharp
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
    var attemptData = await _cache.GetAsync<LoginAttemptData>(cacheKey);
    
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
        // Failed attempt
        if (attemptData == null)
        {
            attemptData = new LoginAttemptData
            {
                Count = 1,
                FirstAttempt = DateTime.UtcNow
            };
        }
        else
        {
            attemptData.Count++;
        }

        await _cache.SetAsync(cacheKey, attemptData, TimeSpan.FromMinutes(15));
        _logger.LogWarning($"Failed login attempt for user: {username} (attempt {attemptData.Count}/5)");
        
        // Generic error message (don't reveal if username exists)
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

// Helper class for cache
private class LoginAttemptData
{
    public int Count { get; set; }
    public DateTime FirstAttempt { get; set; }
}
```

### Verification
- [ ] Rate limiting implemented (5 attempts per 15 minutes)
- [ ] Failed logins tracked in cache
- [ ] Generic error messages (don't reveal username exists)
- [ ] Failed login attempts logged
- [ ] Test: 5 failed attempts → account locked
- [ ] Test: After 15 minutes → account unlocked

---

## VULN-019: No Anti-Forgery Token Validation in Login

**Severity:** MEDIUM  
**CWE ID:** CWE-352  
**OWASP:** A08:2021 - Software and Data Integrity Failures  
**Affected File:** `Controllers/AuthController.cs`  
**Line Number:** 34-36  

### Current Issue
```csharp
[HttpPost]
public async Task<IActionResult> Login(string username, string password)
{
    // Missing [ValidateAntiForgeryToken]
}
```

### Remediation
**File:** `Controllers/AuthController.cs`

**Add attribute to Login:**
```csharp
[HttpPost]
[ValidateAntiForgeryToken]  // Add this
public async Task<IActionResult> Login(string username, string password)
{
    // ... rest of method
}
```

**File:** `Views/Auth/Login.cshtml`

**Add token to form:**
```razor
<form method="post">
    @Html.AntiForgeryToken()  <!-- Add this -->
    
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

### Verification
- [ ] `[ValidateAntiForgeryToken]` added to Login POST
- [ ] `@Html.AntiForgeryToken()` in form
- [ ] Test: Submit form from same site → succeeds
- [ ] Test: CSRF attempt from other site → fails

---

# PHASE 3: MEDIUM-SEVERITY VULNERABILITIES (2 Weeks)

---

## VULN-020: No Audit Logging of Sensitive Operations

**Severity:** MEDIUM  
**CWE ID:** CWE-778  
**OWASP:** A09:2021 - Logging and Monitoring Failures  
**Affected Files:** Multiple controllers  

### Current Issue
No logging of authentication events, transfers, or sensitive operations.

### Remediation
**File:** `Program.cs`

**Step 1: Configure logging (if not already)**
```csharp
builder.Services.AddLogging(config =>
{
    config.ClearProviders();
    config.AddConsole();
    config.AddDebug();
    config.SetMinimumLevel(LogLevel.Information);
    
    // Optional: Add Application Insights
    // config.AddApplicationInsights();
});
```

**File:** `Controllers/AuthController.cs`

**Step 2: Inject ILogger and add logging**
```csharp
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
        _logger.LogWarning($"Failed login attempt for user: {username}");
        ModelState.AddModelError("", "Invalid credentials");
        return View();
    }

    _logger.LogInformation($"Successful login for user: {user.Username} (ID: {user.Id})");
    // ... rest of method
}

[HttpPost]
[ValidateAntiForgeryToken]
public async Task<IActionResult> Register([FromBody] RegisterRequest request)
{
    _logger.LogInformation($"Registration attempt for username: {request.Username}");
    
    // ... registration logic
    
    _logger.LogInformation($"New user registered: {created.Username} (ID: {created.Id})");
    return Ok(...);
}

[HttpGet]
public async Task<IActionResult> Logout()
{
    var username = User?.Identity?.Name ?? "unknown";
    _logger.LogInformation($"User logout: {username}");
    
    await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return RedirectToAction("Login");
}
```

**File:** `Controllers/AdminController.cs`

**Step 3: Add logging for sensitive operations**
```csharp
private readonly ILogger<AdminController> _logger;

public AdminController(AppDbContext db, IConfiguration config, ILogger<AdminController> logger)
{
    _db = db;
    _config = config;
    _logger = logger;
}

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

    _logger.LogInformation($"Transfer initiated: User {currentUserId} transferring {amount} to user {toUserId}");

    // ... transfer logic
    
    _logger.LogInformation($"Transfer completed successfully: {fromUserId} -> {toUserId}, Amount: {amount}");
    return Ok(...);
}
```

### Verification
- [ ] ILogger<T> injected into controllers
- [ ] Login attempts logged (success and failure)
- [ ] Registration events logged
- [ ] Sensitive operations logged (transfers, etc.)
- [ ] Test: Check logs for login events
- [ ] Test: Check logs for transfer events

---

## VULN-016: Potentially Vulnerable Newtonsoft.Json Package

**Severity:** MEDIUM  
**CWE ID:** CWE-1035  
**OWASP:** A06:2021 - Vulnerable and Outdated Components  
**Affected File:** `OWASPDotNetLab.csproj`  

### Current Issue
```xml
<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
```

### Remediation
**Option 1: Migrate to System.Text.Json (RECOMMENDED)**

**File:** `OWASPDotNetLab.csproj`

Remove:
```xml
<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
```

System.Text.Json is included in .NET 8.0 by default.

**Update any code using Newtonsoft:**
```csharp
// Old: using Newtonsoft.Json;
// var obj = JsonConvert.DeserializeObject<T>(json);

// New: using System.Text.Json;
var options = new JsonSerializerOptions();
var obj = System.Text.Json.JsonSerializer.Deserialize<T>(json, options);
```

**Option 2: Update Newtonsoft.Json to latest**

**File:** `OWASPDotNetLab.csproj`

Update to:
```xml
<PackageReference Include="Newtonsoft.Json" Version="13.0.3+" />
```

Then run:
```bash
dotnet restore
```

### Verification
- [ ] `dotnet list package --vulnerable` shows no vulnerabilities
- [ ] Build succeeds with new package configuration
- [ ] Application functionality preserved

---

## VULN-018: No Multi-Factor Authentication (MFA) Support

**Severity:** MEDIUM  
**CWE ID:** CWE-308  
**OWASP:** A07:2021 - Identification and Authentication Failures  

### Remediation
MFA implementation requires significant changes. For now, document the requirement:

**File:** `.github/REMEDIATION_NOTES.md` (NEW)

```markdown
# Future Enhancements

## Multi-Factor Authentication (VULN-018)

Long-term remediation: Implement TOTP (Time-based One-Time Password) MFA using:
- ASP.NET Identity built-in MFA support
- QR code generation (QRCoder NuGet package)
- Authenticator app integration (Google Authenticator, Microsoft Authenticator)

Steps:
1. Migrate to ASP.NET Identity
2. Add MFA enrollment endpoint
3. Add MFA verification during login
4. Add backup codes for account recovery

This is a larger refactor beyond the scope of current critical fixes.
```

---

# IMPLEMENTATION CHECKLIST

## Pre-Implementation
- [ ] Review this entire remediation report
- [ ] Understand all PHASE 1 fixes before starting
- [ ] Backup current code (git commit)
- [ ] Create feature branch for remediation

## PHASE 1 (Critical - 48 hours)

### Secrets Management
- [ ] VULN-004: Remove hardcoded API keys from `appsettings.json`
- [ ] VULN-006: Remove hardcoded connection string from `appsettings.json`
- [ ] Create `SECRETS_TEMPLATE.json`
- [ ] Setup user-secrets for development
- [ ] Update `Program.cs` to load secrets from env vars

### Authorization & Access Control
- [ ] VULN-001: Add `[Authorize(Roles = "ADMIN")]` to AdminController.Index()
- [ ] VULN-002: Add authorization and ownership verification to Transfer()
- [ ] VULN-003: Create RegisterRequest DTO, update Register()

### Data Security
- [ ] VULN-005: Add password hashing to UserService (PasswordHasher)
- [ ] VULN-007: Replace SQL injection in ProductService.Search() with LINQ

### Input Validation
- [ ] VULN-010: Add URL validation and SSRF protection to SSRFController
- [ ] VULN-011: Add file upload validation to UploadController
- [ ] VULN-015: Remove or restrict /api/config endpoint

## PHASE 2 (High - 1 week)

- [ ] VULN-008: HTML-encode output in ProductController.Greet()
- [ ] VULN-009: Remove @Html.Raw() from Comments view
- [ ] VULN-012: Remove `|| true` from environment check
- [ ] VULN-013: Add UseHttpsRedirection() and UseHsts()
- [ ] VULN-014: Update cookie security flags
- [ ] VULN-017: Add rate limiting to Login()
- [ ] VULN-019: Add [ValidateAntiForgeryToken] to Login POST

## PHASE 3 (Medium - 2 weeks)

- [ ] VULN-020: Add logging to all sensitive operations
- [ ] VULN-016: Update/replace Newtonsoft.Json package
- [ ] VULN-018: Document MFA requirement for future work

## Testing & Verification
- [ ] Run `dotnet build` — no errors
- [ ] Run `dotnet build` with `/p:TreatWarningsAsErrors=true`
- [ ] Run `dotnet list package --vulnerable` — no vulnerabilities
- [ ] Manual testing of authentication flow
- [ ] Manual testing of file upload
- [ ] Manual testing of API endpoints
- [ ] Security testing: attempt known exploit patterns

---

# FILES TO MODIFY SUMMARY

| File | VULN IDs | Phase | Changes |
|------|----------|-------|---------|
| `appsettings.json` | 004, 006 | 1 | Remove secrets, use placeholders |
| `Program.cs` | 004, 012, 013, 014, 017 | 1,2 | Add middleware, config, auth |
| `Controllers/AdminController.cs` | 001, 002, 015 | 1 | Add auth, ownership check |
| `Controllers/AuthController.cs` | 003, 017, 019, 020 | 1,2,3 | DTO, rate limit, CSRF, logging |
| `Controllers/ProductController.cs` | 007, 008 | 1,2 | LINQ, HTML encoding |
| `Controllers/UploadController.cs` | 011 | 1 | File validation |
| `Controllers/SSRFController.cs` | 010 | 1 | URL validation |
| `Controllers/CommentController.cs` | 009 | 2 | HTML sanitization |
| `Services/UserService.cs` | 005 | 1 | Password hashing |
| `Views/Comments/Index.cshtml` | 009 | 2 | Remove @Html.Raw |
| `Views/Auth/Login.cshtml` | 019 | 2 | Add CSRF token |
| `Models/RegisterRequest.cs` | 003 | 1 | NEW: DTO for registration |
| `OWASPDotNetLab.csproj` | 016 | 3 | Update Newtonsoft.Json |

---

# SUCCESS CRITERIA

Remediation is **complete** when:

1. ✅ All 20 vulnerabilities are **addressed** (fixed or mitigated)
2. ✅ **No hardcoded secrets** in configuration files
3. ✅ **Authorization checks** in place on sensitive endpoints
4. ✅ **Passwords hashed** (not plaintext)
5. ✅ **Input validation** and output encoding implemented
6. ✅ **HTTPS enforced** with HSTS header
7. ✅ **Cookie security flags** set correctly
8. ✅ **Rate limiting** on login
9. ✅ **Audit logging** for sensitive operations
10. ✅ **Vulnerable packages** updated
11. ✅ `dotnet build` succeeds **without errors**
12. ✅ `dotnet list package --vulnerable` shows **no issues**
13. ✅ All manual tests **pass**

---

# NEXT STEPS

After completing this remediation plan:

1. **Code Review:** Have security-conscious team member review changes
2. **Testing:** Run comprehensive security tests
3. **Deployment:** Deploy to staging environment first
4. **Monitoring:** Enable security logging and monitoring
5. **Re-scan:** Run security assessment again to verify fixes
6. **Documentation:** Update security guidelines for team

---

**Report Generated:** 2026-06-26  
**Total Vulnerabilities Addressed:** 20  
**Estimated Remediation Time:** 3 weeks  
**Status:** Ready for Implementation
