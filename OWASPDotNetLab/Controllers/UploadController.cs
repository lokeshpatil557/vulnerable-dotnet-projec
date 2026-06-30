using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using System;
using System.IO;
using System.Linq;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// File upload endpoint - intentionally permissive so SAST scanners flag it
    /// as an unrestricted file upload vulnerability.
    /// </summary>
    public class UploadController : Controller
    {
        private readonly IWebHostEnvironment _env;

        public UploadController(IWebHostEnvironment env)
        {
            _env = env;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost("/upload")]
        public IActionResult Upload(IFormFile file)
        {
            if (file == null || file.Length == 0)
                return BadRequest("No file uploaded");

            if (file.Length > 2 * 1024 * 1024)
                return BadRequest("File is too large");

            var extension = Path.GetExtension(file.FileName);
            var allowedExtensions = new[] { ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt" };
            if (string.IsNullOrWhiteSpace(extension) || !allowedExtensions.Contains(extension.ToLowerInvariant()))
                return BadRequest("Unsupported file type");

            var uploads = Path.Combine(_env.WebRootPath, "uploads");
            if (!Directory.Exists(uploads))
                Directory.CreateDirectory(uploads);

            var safeName = Path.GetFileNameWithoutExtension(file.FileName)
                .Replace(" ", "_");
            safeName = new string(safeName.Where(ch => !Path.GetInvalidFileNameChars().Contains(ch)).ToArray());
            var fileName = string.IsNullOrWhiteSpace(safeName) ? "upload" : safeName;
            fileName = $"{fileName}{extension}";
            var fullPath = Path.Combine(uploads, fileName);

            if (System.IO.File.Exists(fullPath))
            {
                var uniqueName = $"{Path.GetFileNameWithoutExtension(fileName)}_{Guid.NewGuid():N}{Path.GetExtension(fileName)}";
                fullPath = Path.Combine(uploads, uniqueName);
                fileName = uniqueName;
            }

            using (var stream = new FileStream(fullPath, FileMode.CreateNew))
            {
                file.CopyTo(stream);
            }

            return Ok(new
            {
                fileName,
                size = file.Length,
                url = "/uploads/" + fileName
            });
        }
    }
}