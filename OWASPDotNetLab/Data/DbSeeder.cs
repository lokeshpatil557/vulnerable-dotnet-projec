using Microsoft.AspNetCore.Identity;
using OWASPDotNetLab.Models;

namespace OWASPDotNetLab.Data
{
    public static class DbSeeder
    {
        private static string HashPassword(string password)
        {
            var hasher = new PasswordHasher<User>();
            return hasher.HashPassword(new User(), password);
        }

        public static void Seed(AppDbContext context)
        {
            context.Users.AddRange(
                new User { Id = 1, Username = "alice", Password = HashPassword("alice123"), Email = "alice@owasp.local", Role = "USER", Balance = 500.00m },
                new User { Id = 2, Username = "bob", Password = HashPassword("bob123"), Email = "bob@owasp.local", Role = "USER", Balance = 300.00m },
                new User { Id = 3, Username = "admin", Password = HashPassword("admin123"), Email = "admin@owasp.local", Role = "ADMIN", Balance = 99999.99m }
            );

            context.Products.AddRange(
                new Product { Id = 1, Name = "Laptop", Description = "14-inch developer laptop", Price = 1499.99m },
                new Product { Id = 2, Name = "Mouse", Description = "Wireless optical mouse", Price = 24.99m },
                new Product { Id = 3, Name = "Keyboard", Description = "Mechanical keyboard with RGB", Price = 129.99m }
            );

            context.Comments.AddRange(
                new Comment { Id = 1, Author = "System", Body = "Welcome to OWASP Lab" }
            );

            context.SaveChanges();
        }
    }
}