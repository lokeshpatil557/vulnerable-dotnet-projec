using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Services;

var builder = WebApplication.CreateBuilder(args);

// Load environment variables and user secrets
builder.Configuration
    .AddUserSecrets<Program>()
    .AddEnvironmentVariables();

// Validate required configuration
var requiredKeys = new[] { "JWT_SECRET", "ADMIN_USERNAME", "ADMIN_PASSWORD" };
foreach (var key in requiredKeys)
{
    if (string.IsNullOrEmpty(builder.Configuration[key]))
    {
        Console.WriteLine($"Warning: Configuration key '{key}' is not set. Using placeholder value for development only.");
    }
}

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseInMemoryDatabase("OWASPDotNetLab"));

// Add distributed caching for rate limiting (use in-memory cache for development)
builder.Services.AddDistributedMemoryCache();

builder.Services.AddScoped<UserService>();
builder.Services.AddScoped<ProductService>();

builder.Services.AddHttpClient();

builder.Services.AddLogging(options =>
{
    options.AddConsole();
    options.AddDebug();
});

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.LogoutPath = "/Auth/Logout";
        options.AccessDeniedPath = "/Auth/AccessDenied";
        
        // Secure cookie configuration
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;  // HTTPS only
        options.Cookie.HttpOnly = true;                           // Block JavaScript access
        options.Cookie.SameSite = SameSiteMode.Strict;           // CSRF protection
        
        // Expiration settings
        options.ExpireTimeSpan = TimeSpan.FromMinutes(20);
        options.SlidingExpiration = true;
    });

builder.Services.AddControllersWithViews();

var app = builder.Build();

// Add HTTPS redirection
app.UseHttpsRedirection();

// Add HSTS header
app.UseHsts();

// Environment-specific error handling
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
    pattern: "{controller=Auth}/{action=Login}/{id?}");

// Seed the in-memory database
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    DbSeeder.Seed(db);
}

app.Run();