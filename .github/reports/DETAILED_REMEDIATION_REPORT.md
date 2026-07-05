var searchTerm = q.Trim();
var results = _db.Products
    .FromSqlInterpolated($"SELECT * FROM Products WHERE Name LIKE {searchTerm}")
    .ToList();
var safeName = HtmlEncoder.Default.Encode(name ?? string.Empty);
[Authorize(Roles = "ADMIN")]
public IActionResult Index()
{
    // Code for the Index action
}
var passwordHasher = new PasswordHasher<User>();
var hashedPassword = passwordHasher.HashPassword(user, password);


> **Build verified: dotnet build passed** (recorded by the workflow after the agent emitted an empty patch set, or after patches applied cleanly).
