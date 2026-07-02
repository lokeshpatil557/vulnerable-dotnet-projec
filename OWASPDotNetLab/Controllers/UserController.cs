using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Services;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    public class UserController : Controller
    {
        private readonly UserService _users;

        public UserController(UserService users)
        {
            _users = users;
        }

        public IActionResult Index()
        {
            var all = _users.GetAll();
            return View(all);
        }

        [HttpGet("/api/profile/{id}")]
        [Authorize]
        public IActionResult Profile(int id)
        {
            if (!IsAuthorizedForUser(id))
            {
                return Forbid();
            }

            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(user);
        }

        [HttpGet("/api/user/{id}")]
        [Authorize]
        public IActionResult GetUser(int id)
        {
            if (!IsAuthorizedForUser(id))
            {
                return Forbid();
            }

            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(user);
        }

        private bool IsAuthorizedForUser(int requestedUserId)
        {
            var currentUserIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(currentUserIdClaim, out var currentUserId))
            {
                return false;
            }

            return User.IsInRole("ADMIN") || currentUserId == requestedUserId;
        }
    }
}