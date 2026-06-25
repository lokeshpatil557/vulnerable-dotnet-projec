using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// File upload endpoint.
    ///
    /// FIX (F-006 / F-024):
    ///  - uploads are stored OUTSIDE <c>wwwroot</c> (ContentRoot/uploads) so the
    ///    static file middleware cannot serve them;
    ///  - the file is renamed to a random GUID with a safe extension;
    ///  - the extension is checked against a strict allow-list;
    ///  - the file size is capped;
    ///  - the first bytes are inspected against a magic-number allow-list to
    ///    reject disguised files;
    ///  - downloads are served by an authorized controller action that streams
    ///    the file with a forced <c>Content-Disposition: attachment</c>.
    ///
    /// FIX (R-001): Each uploaded file is persisted with its uploaderId; the
    /// Download action enforces resource-based authorisation (the caller must
    /// be the uploader, or in role ADMIN).
    /// </summary>
    [Authorize]
    public class UploadController : Controller
    {
        private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt"
        };

        private static readonly Dictionary<string, byte[]> MagicSignatures = new(StringComparer.OrdinalIgnoreCase)
        {
            [".png"]  = new byte[] { 0x89, 0x50, 0x4E, 0x47 },
            [".jpg"]  = new byte[] { 0xFF, 0xD8, 0xFF },
            [".jpeg"] = new byte[] { 0xFF, 0xD8, 0xFF },
            [".gif"]  = new byte[] { 0x47, 0x49, 0x46, 0x38 },
            [".pdf"]  = new byte[] { 0x25, 0x50, 0x44, 0x46 },
            [".txt"]  = Array.Empty<byte>() // plain text - no signature, validated by extension only
        };

        private const long MaxFileSize = 5L * 1024L * 1024L; // 5 MiB
        private const int  SignatureCheckSize = 8;

        private readonly IWebHostEnvironment _env;
        private readonly ILogger<UploadController> _logger;
        private readonly AppDbContext _db;

        public UploadController(IWebHostEnvironment env,
                                ILogger<UploadController> logger,
                                AppDbContext db)
        {
            _env = env;
            _logger = logger;
            _db = db;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost("/upload")]
        [RequestSizeLimit(MaxFileSize)]
        [AutoValidateAntiforgeryToken] // FIX R-014
        public async Task<IActionResult> Upload(IFormFile file)
        {
            if (file == null || file.Length == 0)
                return BadRequest("No file uploaded");

            if (file.Length > MaxFileSize)
                return BadRequest($"File too large (max {MaxFileSize} bytes).");

            // R-001: derive uploader id from the authenticated principal.
            var uploaderIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(uploaderIdClaim, out var uploaderId))
                return Unauthorized();

            // 1) Extension allow-list
            var ext = Path.GetExtension(file.FileName);
            if (string.IsNullOrEmpty(ext) || !AllowedExtensions.Contains(ext))
                return BadRequest("File type not allowed.");

            // 2) Magic-number / signature check
            await using (var probe = file.OpenReadStream())
            {
                var header = new byte[SignatureCheckSize];
                var read = await probe.ReadAsync(header, 0, SignatureCheckSize);
                if (read > 0)
                {
                    var expected = MagicSignatures[ext];
                    if (expected.Length > 0 && !header.Take(expected.Length).SequenceEqual(expected))
                        return BadRequest("File contents do not match its extension.");
                }
            }

            // 3) Storage OUTSIDE wwwroot
            var uploadsRoot = Path.Combine(_env.ContentRootPath, "uploads");
            Directory.CreateDirectory(uploadsRoot);

            var safeName = Guid.NewGuid().ToString("N") + ext.ToLowerInvariant();
            var fullPath = Path.Combine(uploadsRoot, safeName);

            await using (var stream = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write))
            {
                await file.CopyToAsync(stream);
            }

            // R-001: persist (uploaderId, fileName) binding so Download can
            // perform resource-based authorisation.
            var record = new UploadedFile
            {
                Id = _db.UploadedFiles.Any() ? _db.UploadedFiles.Max(f => f.Id) + 1 : 1,
                FileName = safeName,
                UploaderId = uploaderId,
                UploadedAt = DateTime.UtcNow,
                Size = file.Length
            };
            _db.UploadedFiles.Add(record);
            _db.SaveChanges();

            _logger.LogInformation("Upload stored as {SafeName} (size={Size}, uploader={UploaderId}).",
                                   safeName, file.Length, uploaderId);

            return Ok(new
            {
                fileName = safeName,
                size = file.Length,
                // R-001: do NOT return a usable downloadUrl - downloads require
                // an authorisation check that the caller cannot bypass. The
                // browser-side helper below drives the request through the
                // controller action which enforces ownership.
                downloadUrl = "/Upload/Download/" + safeName
            });
        }

        [HttpGet("/Upload/Download/{name}")]
        [Authorize]
        public IActionResult Download(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Contains("..") || name.Contains('/') || name.Contains('\\'))
                return BadRequest("Invalid name.");

            var ext = Path.GetExtension(name);
            if (string.IsNullOrEmpty(ext) || !AllowedExtensions.Contains(ext))
                return BadRequest("File type not allowed.");

            // R-001: resource-based authorisation. The caller must be the
            // uploader (compared via ClaimTypes.NameIdentifier) or hold the
            // ADMIN role. GUID-only secrecy is insufficient.
            var currentIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(currentIdClaim, out var currentId))
                return Unauthorized();

            var record = _db.UploadedFiles.FirstOrDefault(f => f.FileName == name);
            if (record == null)
                return NotFound();

            if (record.UploaderId != currentId && !User.IsInRole("ADMIN"))
                return Forbid();

            var uploadsRoot = Path.Combine(_env.ContentRootPath, "uploads");
            var fullPath = Path.Combine(uploadsRoot, name);
            if (!System.IO.File.Exists(fullPath))
                return NotFound();

            // Force a download - no inline rendering as HTML.
            return PhysicalFile(fullPath, "application/octet-stream", fileDownloadName: name);
        }
    }
}