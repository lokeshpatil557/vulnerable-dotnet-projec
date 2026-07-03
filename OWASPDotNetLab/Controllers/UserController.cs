// Ye sab Claims ke andar store hote hain.
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
// Ye ASP.NET MVC ka namespace hai.
using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Services;

namespace OWASPDotNetLab.Controllers
{
    [Authorize]
    public class UserController : Controller
    {
        private readonly UserService _users;
        // Ye constructor dependency injection ke liye hai. UserService ko inject kar raha hai.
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
        public IActionResult Profile(int id)
        {
            var currentUserId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(currentUserId) || !int.TryParse(currentUserId, out var currentId))
            {
                return Unauthorized();
            }

            if (currentId != id)
            {
                return Forbid();
            }

            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(user);
        }

        [HttpGet("/api/user/{id}")]
        [Authorize(Roles = "ADMIN")]
        public IActionResult GetUser(int id)
        {
            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(user);
        }
    }
}