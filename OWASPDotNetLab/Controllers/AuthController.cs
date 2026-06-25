using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Models;
using OWASPDotNetLab.Services;
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Security.Claims;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Authentication-related endpoints.
    ///
    /// FIX (F-012 / F-019 / F-020 / F-023):
    ///  - login and register endpoints are rate-limited via the "auth" policy;
    ///  - registration binds to a DTO that explicitly accepts only Username,
    ///    Password, Email; the Role and Balance are server-controlled;
    ///  - failed logins and successful logins are logged via <see cref="ILogger{T}"/>;
    ///  - global anti-forgery is enabled in <c>Program.cs</c>.
    /// </summary>
    public class AuthController : Controller
    {
        private readonly UserService _users;
        private readonly ILogger<AuthController> _logger;

        public AuthController(UserService users, ILogger<AuthController> logger)
        {
            _users = users;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Login()
        {
            return View();
        }

        [HttpPost]
        [AllowAnonymous]
        [EnableRateLimiting("auth")]
        [AutoValidateAntiforgeryToken] // FIX R-014: explicit, self-documenting.
        public async Task<IActionResult> Login(string username, string password)
        {
            var user = _users.Authenticate(username, password);
            if (user == null)
            {
                _logger.LogWarning("Failed login for username '{Username}'.", username);
                ModelState.AddModelError("", "Invalid credentials");
                return View();
            }

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.Role, user.Role)
            };
            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            var principal = new ClaimsPrincipal(identity);

            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
            _logger.LogInformation("User {Username} (id={Id}) signed in.", user.Username, user.Id);

            return RedirectToAction("Index", "Dashboard");
        }

        [HttpGet]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Login");
        }

        [HttpGet]
        public IActionResult Register()
        {
            return View();
        }

        [HttpPost]
        [AllowAnonymous]
        [EnableRateLimiting("auth")]
        [AutoValidateAntiforgeryToken] // FIX R-014
        public IActionResult Register([FromBody] RegisterRequest request)
        {
            if (request == null)
                return BadRequest("Invalid request.");

            // FIX (F-012): Reject unknown JSON properties so attackers cannot
            // smuggle role, balance, or id through mass assignment.
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            // FIX (F-012): Use the DTO; UserService.Create server-controls Role
            // and Balance (set to "USER" and 0) and hashes the password.
            var created = _users.Create(request.Username, request.Password, request.Email);
            _logger.LogInformation("New user registered: {Username} (id={Id}).", created.Username, created.Id);

            return Ok(new { id = created.Id, username = created.Username });
        }
    }

    /// <summary>
    /// FIX (F-012 / F-021): DTO used for the registration endpoint. Unknown JSON
    /// properties are rejected (UnmappedMemberHandling.Disallow) and the only
    /// fields accepted from the client are Username, Password, Email.
    /// </summary>
    public class RegisterRequest
    {
        [Required, StringLength(64, MinimumLength = 3)]
        public string Username { get; set; }

        [Required, StringLength(128, MinimumLength = 8)]
        public string Password { get; set; }

        [EmailAddress, StringLength(254)]
        public string Email { get; set; }
    }
}