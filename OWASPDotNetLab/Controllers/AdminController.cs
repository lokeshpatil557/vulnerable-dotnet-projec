using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Data;
using System.Linq;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    [Authorize(Roles = "ADMIN")]
    public class AdminController : Controller
    {
        private readonly AppDbContext _db;

        public AdminController(AppDbContext db)
        {
            _db = db;
        }
// starting from here
        public IActionResult Index()
        {
            var users = _db.Users.ToList();
            return View(users);
        }

        [HttpGet("/api/config")]
        public IActionResult Config()
        {
            return NotFound(new { message = "Configuration is not exposed in this deployment." });
        }

        [HttpPost("/api/transfer")]
        public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
        {
            if (amount <= 0)
            {
                return BadRequest("amount must be positive");
            }

            var currentUserId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(currentUserId) || !int.TryParse(currentUserId, out var currentId))
            {
                return Unauthorized();
            }

            if (fromUserId != currentId)
            {
                return Forbid();
            }

            var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
            var to = _db.Users.FirstOrDefault(u => u.Id == toUserId);

            if (from == null || to == null)
                return BadRequest("Invalid accounts");

            if (from.Balance < amount)
            {
                return BadRequest("Insufficient balance");
            }

            from.Balance -= amount;
            to.Balance += amount;
            _db.SaveChanges();

            return Ok(new
            {
                fromUser = from.Username,
                fromBalance = from.Balance,
                toUser = to.Username,
                toBalance = to.Balance,
                amount
            });
        }
    }
}