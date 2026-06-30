using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Models;
using OWASPDotNetLab.Services;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Authentication-related endpoints with security controls.
    /// </summary>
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

        [HttpGet]
        public IActionResult Login()
        {
            return View();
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

        [HttpGet]
        public async Task<IActionResult> Logout()
        {
            var username = User?.Identity?.Name ?? "unknown";
            _logger.LogInformation($"User logout: {username}");
            
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login");
        }

        [HttpGet]
        public IActionResult Register()
        {
            return View();
        }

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

        // Helper class for rate limiting
        private class LoginAttempts
        {
            public int Count { get; set; }
            public DateTime FirstAttempt { get; set; }
        }
    }
}