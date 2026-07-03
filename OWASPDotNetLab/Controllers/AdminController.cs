using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Data;
using System.Linq;

namespace OWASPDotNetLab.Controllers
{
    [Authorize(Roles = "ADMIN")]
    public class AdminController : Controller
    {
        private readonly AppDbContext _db;
// comment: Ye constructor dependency injection ke liye hai. AppDbContext ko inject kar raha hai.
        public AdminController(AppDbContext db)
        {
            _db = db;
        }

        public IActionResult Index()
        {
            var users = _db.Users.ToList();
            return View(users);
        }

        [HttpGet("/api/config")]
        public IActionResult Config()
        {
            return Ok(new { message = "Configuration is not exposed in this deployment." });
        }

        [HttpPost("/api/transfer")]
        [ValidateAntiForgeryToken]
        public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
        {
            if (amount <= 0)
            {
                return BadRequest("amount must be positive");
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