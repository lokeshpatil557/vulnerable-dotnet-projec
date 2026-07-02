using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace OWASPDotNetLab.Controllers
{
    public class UploadController : Controller
    {
        private readonly IWebHostEnvironment _env;
        private readonly IConfiguration _config;

        private static readonly Dictionary<string, byte[][]> _fileSignatures = new(StringComparer.OrdinalIgnoreCase)
        {
            [".jpg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
            [".jpeg"] = new[] { new byte[] { 0xFF, 0xD8, 0xFF } },
            [".png"] = new[] { new byte[] { 0x89, 0x50, 0x4E, 0x47 } },
            [".gif"] = new[] { new byte[] { 0x47, 0x49, 0x46, 0x38 } }
        };

        public UploadController(IWebHostEnvironment env, IConfiguration config)
        {
            _env = env;
            _config = config;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost("/upload")]
        [Authorize]
        [ValidateAntiForgeryToken]
        public IActionResult Upload([FromForm] IFormFile file)
        {
            if (file == null || file.Length == 0)
                return BadRequest("No file uploaded");

            var allowedExtensions = _config.GetSection("Upload:AllowedExtensions").GetChildren().Select(c => c.Value).ToArray();
            var maxSize = _config.GetValue<long>("Upload:MaxFileSizeBytes", 1048576);
            var extension = Path.GetExtension(file.FileName).ToLowerInvariant();

            if (!allowedExtensions.Contains(extension))
            {
                return BadRequest("File type is not allowed");
            }

            if (file.Length > maxSize)
            {
                return BadRequest("File exceeds size limit");
            }

            if (!IsValidFileContents(file, extension))
            {
                return BadRequest("File contents do not match the expected file type");
            }

            var uploads = Path.Combine(_env.ContentRootPath, "uploads");
            if (!Directory.Exists(uploads))
                Directory.CreateDirectory(uploads);

            var safeName = $"{Guid.NewGuid():N}{extension}";
            var fullPath = Path.Combine(uploads, safeName);

            using (var stream = new FileStream(fullPath, FileMode.Create))
            {
                file.CopyTo(stream);
            }

            return Ok(new
            {
                fileName = safeName,
                size = file.Length,
                url = "/uploads/" + safeName
            });
        }

        [HttpGet("/uploads/{fileName}")]
        [Authorize]
        public IActionResult Download(string fileName)
        {
            if (string.IsNullOrWhiteSpace(fileName))
            {
                return BadRequest("Invalid file name");
            }

            var safeFileName = Path.GetFileName(fileName);
            if (string.IsNullOrEmpty(safeFileName) || !string.Equals(safeFileName, fileName, StringComparison.Ordinal))
            {
                return BadRequest("Invalid file name");
            }

            var uploads = Path.Combine(_env.ContentRootPath, "uploads");
            var fullPath = Path.Combine(uploads, safeFileName);
            if (!System.IO.File.Exists(fullPath))
            {
                return NotFound();
            }

            var extension = Path.GetExtension(fileName).ToLowerInvariant();
            var contentType = extension switch
            {
                ".jpg" => "image/jpeg",
                ".jpeg" => "image/jpeg",
                ".png" => "image/png",
                ".gif" => "image/gif",
                ".txt" => "text/plain; charset=utf-8",
                _ => "application/octet-stream"
            };

            return PhysicalFile(fullPath, contentType, fileName);
        }

        private static bool IsValidFileContents(IFormFile file, string extension)
        {
            if (string.Equals(extension, ".txt", StringComparison.OrdinalIgnoreCase))
            {
                return IsPlainText(file);
            }

            if (!_fileSignatures.TryGetValue(extension, out var signatures))
            {
                return false;
            }

            using var stream = file.OpenReadStream();
            return HasValidSignature(stream, signatures);
        }

        private static bool HasValidSignature(Stream stream, byte[][] signatures)
        {
            var maxSignatureLength = signatures.Max(s => s.Length);
            var buffer = new byte[maxSignatureLength];
            var bytesRead = stream.Read(buffer, 0, buffer.Length);

            foreach (var signature in signatures)
            {
                if (bytesRead >= signature.Length && buffer.Take(signature.Length).SequenceEqual(signature))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsPlainText(IFormFile file)
        {
            var buffer = new byte[4096];
            using var stream = file.OpenReadStream();
            var bytesRead = stream.Read(buffer, 0, buffer.Length);
            for (var i = 0; i < bytesRead; i++)
            {
                var b = buffer[i];
                if (b == 9 || b == 10 || b == 13)
                {
                    continue;
                }

                if (b < 32 || b > 126)
                {
                    return false;
                }
            }

            return true;
        }
    }
}