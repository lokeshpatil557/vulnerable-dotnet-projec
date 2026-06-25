using System;

namespace OWASPDotNetLab.Models
{
    /// <summary>
    /// FIX (R-001): Persists the (uploader, file) binding so the Download
    /// endpoint can enforce resource-based authorisation instead of relying on
    /// GUID secrecy.
    /// </summary>
    public class UploadedFile
    {
        public int Id { get; set; }

        /// <summary>
        /// Random GUID-derived file name as written to disk (extension included).
        /// </summary>
        public string FileName { get; set; }

        /// <summary>
        /// Foreign key to <see cref="User"/> - the uploader principal.
        /// </summary>
        public int UploaderId { get; set; }

        public DateTime UploadedAt { get; set; }

        public long Size { get; set; }
    }
}