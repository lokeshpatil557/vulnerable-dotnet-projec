using System.ComponentModel.DataAnnotations;

namespace OWASPDotNetLab.Models
{
    public class User
    {
        public int Id { get; set; }

        [Required]
        [StringLength(50)]
        public string Username { get; set; }

        [Required]
        [StringLength(100)]
        public string Password { get; set; }

        [EmailAddress]
        [StringLength(256)]
        public string Email { get; set; }

        [StringLength(20)]
        public string Role { get; set; } = "USER";

        [Range(0, 1000000000)]
        public decimal Balance { get; set; }
    }
}