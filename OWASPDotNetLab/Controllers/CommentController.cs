using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Comments board.
    ///
    /// FIX (F-003): Stored XSS is closed. Inputs are length-validated, control
    /// characters are stripped, and the view renders <c>@c.Body</c> via Razor's
    /// auto-encoded output rather than <c>@c.Raw(c.Body)</c>.
    ///
    /// FIX (R-016): Posting a comment requires authentication. The author is
    /// bound server-side from <c>User.Identity.Name</c> instead of trusting a
    /// client-supplied form field, removing the impersonation / spam vector.
    /// </summary>
    [Authorize]
    public class CommentController : Controller
    {
        private const int MaxBodyLength = 1024;

        private readonly AppDbContext _db;
        private readonly ILogger<CommentController> _logger;

        public CommentController(AppDbContext db, ILogger<CommentController> logger)
        {
            _db = db;
            _logger = logger;
        }

        public IActionResult Index()
        {
            var comments = _db.Comments.ToList();
            return View(comments);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [AutoValidateAntiforgeryToken] // FIX R-014
        public IActionResult Create([Required, StringLength(MaxBodyLength)] string body)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            // R-016: bind the author server-side from the authenticated
            // principal. The form no longer accepts a client-supplied Author.
            var author = User.Identity?.Name ?? "anonymous";

            // Strip control characters that could break Razor output, then re-encode
            // (Razor will encode on render as a second layer of defense).
            var safeAuthor = new string((author ?? string.Empty).Where(c => !char.IsControl(c)).ToArray());
            var safeBody   = new string((body   ?? string.Empty).Where(c => !char.IsControl(c)).ToArray());

            // R-012: explicit Id because EF InMemory + ValueGeneratedNever.
            var nextId = _db.Comments.Any() ? _db.Comments.Max(c => c.Id) + 1 : 1;
            var c = new Comment
            {
                Id = nextId,
                Author = safeAuthor,
                Body   = safeBody
            };
            _db.Comments.Add(c);
            _db.SaveChanges();

            _logger.LogInformation("Comment posted by {Author} (length={Length}).", safeAuthor, safeBody.Length);
            return RedirectToAction("Index");
        }
    }
}