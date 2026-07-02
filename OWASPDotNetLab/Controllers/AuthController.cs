using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Models;
using OWASPDotNetLab.Services;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    public class AuthController : Controller
    {
        private readonly UserService _users;
        private readonly LoginAttemptTracker _loginAttempts;
        private readonly ILogger<AuthController> _logger;

        public AuthController(UserService users, LoginAttemptTracker loginAttempts, ILogger<AuthController> logger)
        {
            _users = users;
            _loginAttempts = loginAttempts;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Login()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("LoginPolicy")]
        public async Task<IActionResult> Login(string username, string password)
        {
            var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var ipKey = $"ip:{remoteIp}";
            var userKey = $"user:{username?.ToLowerInvariant() ?? string.Empty}";

            var ipLocked = _loginAttempts.IsLocked(ipKey, out var ipLockout);
            var userLocked = _loginAttempts.IsLocked(userKey, out var userLockout);
            if (ipLocked || userLocked)
            {
                _logger.LogWarning("Login throttled for username {Username} from IP {RemoteIp}. IpLockout={IpLockout}, UserLockout={UserLockout}", username, remoteIp, ipLockout, userLockout);
                return StatusCode(StatusCodes.Status429TooManyRequests, "Too many login attempts. Try again later.");
            }

            if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            {
                _logger.LogWarning("Rejected weak password attempt for username {Username} from IP {RemoteIp}", username, remoteIp);
                ModelState.AddModelError("", "Invalid credentials");
                return View();
            }

            var user = _users.Authenticate(username, password);
            if (user == null)
            {
                _loginAttempts.RecordFailure(ipKey);
                _loginAttempts.RecordFailure(userKey);
                _logger.LogWarning("Failed login attempt for username {Username} from IP {RemoteIp}", username, remoteIp);
                ModelState.AddModelError("", "Invalid credentials");
                return View();
            }

            _loginAttempts.Reset(ipKey);
            _loginAttempts.Reset(userKey);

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

        [HttpPost]
        [ValidateAntiForgeryToken]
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
        [ValidateAntiForgeryToken]
        public IActionResult Register([FromBody] UserRegistrationRequest request)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            if (request == null)
            {
                return BadRequest("Request body is required");
            }

            if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
            {
                return BadRequest("Username and password are required");
            }

            if (request.Password.Length < 8)
            {
                return BadRequest("Password must be at least 8 characters long");
            }

            var created = _users.Create(new User
            {
                Username = request.Username,
                Password = request.Password,
                Email = request.Email,
                Role = "USER"
            });

            if (created == null)
            {
                return BadRequest("User could not be created");
            }

            return Ok(new { id = created.Id, role = created.Role, balance = created.Balance });
        }
    }

    public class UserRegistrationRequest
    {
        public string Username { get; set; }
        public string Password { get; set; }
        public string Email { get; set; }
    }
}