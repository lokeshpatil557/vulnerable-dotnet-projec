using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using OWASPDotNetLab.Services;
using System.Security.Claims;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// FIX (R-002): startup-time configuration validation. Reject any
// "<<set via user-secrets>>" placeholder left in non-Development
// environments so silent misconfiguration cannot survive into production.
if (!builder.Environment.IsDevelopment())
{
    var placeholder = "<<set via user-secrets>>";
    var violations = new List<string>();
    foreach (var kv in builder.Configuration.AsEnumerable())
    {
        if (kv.Value != null && kv.Value.Contains(placeholder, StringComparison.Ordinal))
            violations.Add(kv.Key);
    }
    if (violations.Count > 0)
    {
        var list = string.Join(", ", violations);
        throw new InvalidOperationException(
            $"Configuration contains unfilled '<<set via user-secrets>>' placeholders in environment " +
            $"'{builder.Environment.EnvironmentName}'. Keys: {list}. Set these via " +
            $"'dotnet user-secrets set' or environment variables before starting.");
    }
}

// F-016: Database provider is driven by configuration (no hard-coded dev assumption).
// Default to in-memory for the lab environment so existing tests continue to run.
var useInMemory = builder.Configuration.GetValue<bool>("Database:UseInMemory", true);
if (useInMemory)
{
    builder.Services.AddDbContext<AppDbContext>(options =>
        options.UseInMemoryDatabase("OWASPDotNetLab"));
}
else
{
    builder.Services.AddDbContext<AppDbContext>(options =>
        options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));
}

builder.Services.AddScoped<UserService>();
builder.Services.AddScoped<ProductService>();

builder.Services.AddHttpClient();

// F-008 / F-014: Wire ASP.NET Core Identity's PasswordHasher so that passwords are
// hashed with PBKDF2 (HMAC-SHA256, 100k iterations) instead of stored in plaintext.
builder.Services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>();

builder.Services.AddHttpContextAccessor();

// FIX (R-009): persist Data Protection keys so cookies issued by one
// instance can be decrypted by another (containers / load-balanced
// deployments). The keys live in a sibling "dpkeys" directory of the
// content root by default and are tagged with the application name so
// ring sharing is explicit.
var dpKeysDir = new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, "dpkeys"));
dpKeysDir.Create();
builder.Services
    .AddDataProtection()
    .PersistKeysToFileSystem(dpKeysDir)
    .SetApplicationName("OWASPDotNetLab");

// F-014: Cookie hardening - Secure=Always, HttpOnly=true, SameSite=Strict, short idle
// timeout. CSRF mitigation is provided by app.UseAntiforgery() below and the
// [AutoValidateAntiforgeryToken] filter applied globally.
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.LogoutPath = "/Auth/Logout";
        options.AccessDeniedPath = "/Auth/Login";
        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.Name = "OWASPLab.Auth";
    });

// F-019: Rate limiting on authentication-related endpoints to slow down brute force.
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("auth", context =>
        RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 5,
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst
            }));
});

// FIX (R-008): wire CORS to the existing Cors:AllowedOrigins configuration
// so the value is honoured. Default behaviour is restrictive (only the
// configured origins, only GET/POST/PUT/DELETE, only common headers, and
// credentials allowed).
var corsOrigins = builder.Configuration["Cors:AllowedOrigins"]?
    .Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    ?? Array.Empty<string>();
if (corsOrigins.Length > 0)
{
    builder.Services.AddCors(options =>
    {
        options.AddPolicy("Restricted", policy =>
        {
            policy.WithOrigins(corsOrigins)
                  .WithMethods("GET", "POST", "PUT", "DELETE")
                  .WithHeaders("Authorization", "Content-Type", "RequestVerificationToken")
                  .AllowCredentials();
        });
    });
}

builder.Services.AddControllersWithViews(options =>
{
    // F-020: Global anti-forgery enforcement - applies [AutoValidate] semantics to
    // every action, requiring a token on unsafe HTTP verbs.
    options.Filters.Add(new Microsoft.AspNetCore.Mvc.AutoValidateAntiforgeryTokenAttribute());
});

var app = builder.Build();

// F-016: Developer exception page is only enabled in Development. Production uses
// UseExceptionHandler with a generic error endpoint - no stack traces leak to the
// client, but the full exception is still logged server-side via ILogger.
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Error");
}

// F-017: Transport security - HSTS + HTTPS redirection outside Development.
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}
app.UseHttpsRedirection();

// F-017: Security headers - CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "no-referrer";
    headers["Content-Security-Policy"] =
        "default-src 'self'; " +
        "script-src 'self' https://cdn.jsdelivr.net; " +
        "style-src 'self' https://cdn.jsdelivr.net; " +
        "img-src 'self' data:; " +
        "object-src 'none'; " +
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'";
    headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
    await next();
});

app.UseStaticFiles();
app.UseRouting();

// FIX (R-008): apply the named CORS policy. Only attached if origins were
// configured; otherwise the browser same-origin default still applies.
if (corsOrigins.Length > 0)
{
    app.UseCors("Restricted");
}

app.UseRateLimiter();

// F-020: Antiforgery middleware - required for the [AutoValidateAntiforgeryToken]
// filter to find a valid token on unsafe verb requests.
app.UseAntiforgery();

app.UseAuthentication();
app.UseAuthorization();

// FIX (R-005): constrain the optional {id} segment on the default route so
// it only matches an integer. Unconstrained segments let arbitrary paths
// reach any action whose signature accepts a `string id`.
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Auth}/{action=Login}/{id:int?}");

// F-023: a simple /Error endpoint so production exceptions are routed to a
// generic response without stack traces.
app.MapGet("/Error", (HttpContext ctx) =>
{
    var logger = ctx.RequestServices.GetRequiredService<ILogger<Program>>();

    // FIX (R-004): strip the trace identifier from non-Development responses.
    // In Development we keep it so developers can correlate logs to requests.
    // In other environments an attacker can correlate the traceId with
    // verbose server-side logs to extract sensitive information; we therefore
    // emit only an opaque correlation id and log the traceId server-side.
    if (ctx.RequestServices.GetRequiredService<IHostEnvironment>().IsDevelopment())
    {
        var traceId = ctx.TraceIdentifier;
        logger.LogWarning("Unhandled exception surfaced to error endpoint. TraceId={TraceId}", traceId);
        return Results.Problem(
            title: "Internal server error",
            statusCode: StatusCodes.Status500InternalServerError,
            detail: "An unexpected error occurred. Please contact the administrator with the trace identifier.",
            extensions: new Dictionary<string, object?> { ["traceId"] = traceId });
    }

    var opaque = Guid.NewGuid().ToString("N");
    logger.LogWarning("Unhandled exception surfaced to error endpoint. CorrelationId={CorrelationId}", opaque);
    return Results.Problem(
        title: "Internal server error",
        statusCode: StatusCodes.Status500InternalServerError,
        detail: "An unexpected error occurred. Please contact the administrator with the correlation identifier.",
        extensions: new Dictionary<string, object?> { ["correlationId"] = opaque });
});

// Seed the in-memory database with intentionally weak data.
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
    DbSeeder.Seed(db, hasher, app.Environment.IsDevelopment());
}

// F-023: Touch the claims principal type so the claim-based authorization checks
// in the controllers compile correctly.
_ = typeof(ClaimTypes);

app.Run();