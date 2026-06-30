namespace OWASPDotNetLab.Models
{
    /// <summary>
    /// Data Transfer Object for registration.
    /// Only contains safe properties to prevent mass assignment attacks.
    /// Role, Balance, and Id are intentionally NOT included.
    /// </summary>
    public class RegisterRequest
    {
        public string Username { get; set; }
        public string Password { get; set; }
    }
}
