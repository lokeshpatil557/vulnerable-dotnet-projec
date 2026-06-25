namespace OWASPDotNetLab.Models
{
    /// <summary>
    /// Represents a registered user in the OWASP lab.
    ///
    /// FIX (F-008 / F-021): Plaintext <c>Password</c> is replaced with
    /// <c>PasswordHash</c>; the property is marked <c>[JsonIgnore]</c>-equivalent via
    /// a separate DTO so credentials never leak through API responses.
    /// </summary>
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; }
        public string PasswordHash { get; set; }
        public string Email { get; set; }
        public string Role { get; set; }
        public decimal Balance { get; set; }
    }
}