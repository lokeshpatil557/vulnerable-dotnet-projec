using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System.Linq;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Admin endpoints with proper authorization and security controls.
    /// </summary>
    [Authorize(Roles = "ADMIN")]
    public class AdminController : Controller
    {
        private readonly AppDbContext _db;
        private readonly ILogger<AdminController> _logger;

        public AdminController(AppDbContext db, ILogger<AdminController> logger)
        {
            _db = db;
            _logger = logger;
        }

        [Authorize(Roles = "ADMIN")]
        public IActionResult Index()
        {
            _logger.LogInformation("Admin Index accessed by user: {0}", User?.Identity?.Name);
            var users = _db.Users.ToList();
            return View(users);
        }

        [Authorize(Roles = "ADMIN")]
        [HttpPost("/api/transfer")]
        public IActionResult Transfer(int fromUserId, int toUserId, decimal amount)
        {
            // 1. Get current user ID from claims
            var currentUserIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            if (currentUserIdClaim == null || !int.TryParse(currentUserIdClaim.Value, out var currentUserId))
            {
                _logger.LogWarning("Transfer attempt with invalid user claims");
                return Unauthorized();
            }

            // 2. Verify ownership: user can only transfer from their own account
            if (currentUserId != fromUserId)
            {
                _logger.LogWarning($"Unauthorized transfer attempt: User {currentUserId} tried to transfer from account {fromUserId}");
                return Forbid();
            }

            // 3. Validate amount
            if (amount <= 0)
            {
                _logger.LogWarning($"Invalid transfer amount: {amount}");
                return BadRequest("Amount must be greater than zero");
            }

            // 4. Get accounts
            var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
            var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);

            if (from == null || to == null)
            {
                _logger.LogWarning($"Transfer failed: Invalid accounts - from: {fromUserId}, to: {toUserId}");
                return BadRequest("Invalid accounts");
            }

            // 5. Check sufficient balance
            if (from.Balance < amount)
            {
                _logger.LogWarning($"Transfer failed: Insufficient balance. User {currentUserId} has {from.Balance}, tried to transfer {amount}");
                return BadRequest("Insufficient balance");
            }

            // 6. Log transfer initiation
            _logger.LogInformation($"Transfer initiated: User {from.Username} (ID: {fromUserId}) transferring {amount} to {to.Username} (ID: {toUserId})");

            // 7. Execute transfer
            from.Balance -= amount;
            to.Balance   += amount;
            _db.SaveChanges();

            // 8. Log success
            _logger.LogInformation($"Transfer completed successfully: {fromUserId} -> {toUserId}, Amount: {amount}");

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
    }
}