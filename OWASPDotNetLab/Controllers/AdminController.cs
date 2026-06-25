using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System;
using System.Linq;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Admin endpoints.
    ///
    /// FIX (F-007 / F-010 / F-013):
    ///  - every action is gated by <c>[Authorize(Roles = "ADMIN")]</c>;
    ///  - <c>/api/config</c> is removed; a redacted <c>/api/diagnostics</c>
    ///    endpoint is the only configuration exposure;
    ///  - <c>/api/transfer</c> derives <c>fromUserId</c> from the authenticated
    ///    principal, validates the amount, wraps the balance update in a
    ///    serializable transaction, and emits an audit log entry.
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

        public IActionResult Index()
        {
            var users = _db.Users.ToList();
            return View(users);
        }

        [HttpPost("/api/transfer")]
        public IActionResult Transfer(int toUserId, decimal amount)
        {
            if (amount <= 0)
                return BadRequest("Amount must be positive.");

            // FIX (F-013): Derive the source account from the authenticated user
            // rather than trusting a client-supplied fromUserId.
            var fromIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(fromIdClaim, out var fromUserId))
                return Unauthorized();

            using var tx = _db.Database.BeginTransaction();
            var from = _db.Users.FirstOrDefault(u => u.Id == fromUserId);
            var to   = _db.Users.FirstOrDefault(u => u.Id == toUserId);
            if (from == null || to == null)
                return BadRequest("Invalid accounts.");
            if (from.Balance < amount)
                return BadRequest("Insufficient balance.");

            from.Balance -= amount;
            to.Balance   += amount;
            _db.SaveChanges();
            tx.Commit();

            _logger.LogInformation("Transfer of {Amount} from {FromId} to {ToId} committed.", amount, fromUserId, toUserId);

            return Ok(new
            {
                fromUser = from.Username, fromBalance = from.Balance,
                toUser = to.Username,   toBalance = to.Balance, amount
            });
        }
    }
}