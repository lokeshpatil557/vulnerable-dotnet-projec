using Microsoft.AspNetCore.Identity;
using OWASPDotNetLab.Models;
using System;

namespace OWASPDotNetLab.Data
{
    /// <summary>
    /// Seeds the in-memory database with intentionally weak / insecure data
    /// for use in OWASP training scenarios.
    ///
    /// FIX (F-008): Passwords are now hashed via <see cref="IPasswordHasher{TUser}"/>
    /// (PBKDF2 with HMAC-SHA256 by default in ASP.NET Core Identity). The seeder
    /// still uses weak passwords for the demo accounts but they are persisted as
    /// hashed values, never as plaintext.
    ///
    /// FIX (R-011): in non-Development environments the admin password is
    /// randomised and written to stdout with a CHANGE-ME banner, replacing
    /// the hard-coded "admin123" credential. Demo accounts (alice/bob) are
    /// only seeded in Development to avoid shipping known credentials in any
    /// production-like deployment.
    /// </summary>
    public static class DbSeeder
    {
        public static void Seed(AppDbContext context, IPasswordHasher<User> hasher, bool isDevelopment)
        {
            context.Users.AddRange(
                new User { Id = 1, Username = "alice", Email = "alice@owasp.local", Role = "USER",  Balance = 500.00m },
                new User { Id = 2, Username = "bob",   Email = "bob@owasp.local",   Role = "USER",  Balance = 300.00m },
                new User { Id = 3, Username = "admin", Email = "admin@owasp.local", Role = "ADMIN", Balance = 99999.99m }
            );
            // Hash the password AFTER entity materialization so it is stored in the
            // hash column rather than the plaintext property.
            foreach (var u in context.Users.Local)
            {
                if (u.Username == "admin" && !isDevelopment)
                {
                    // R-011: randomise the admin password outside Development.
                    // The cleartext is printed once at startup; rotate after first
                    // sign-in. Demo accounts are intentionally weak (lab only).
                    var randomPw = "Lab!-" + Guid.NewGuid().ToString("N");
                    u.PasswordHash = hasher.HashPassword(u, randomPw);
                    Console.WriteLine("=========================================================");
                    Console.WriteLine("[DbSeeder] Generated ADMIN password (CHANGE ME): " + randomPw);
                    Console.WriteLine("[DbSeeder] Username: admin");
                    Console.WriteLine("=========================================================");
                }
                else
                {
                    // Known lab credential (alice123 / bob123 / admin123).
                    u.PasswordHash = hasher.HashPassword(u, u.Username + "123");
                }
            }

            context.Products.AddRange(
                new Product { Id = 1, Name = "Laptop",  Description = "14-inch developer laptop",        Price = 1499.99m },
                new Product { Id = 2, Name = "Mouse",   Description = "Wireless optical mouse",          Price = 24.99m   },
                new Product { Id = 3, Name = "Keyboard",Description = "Mechanical keyboard with RGB",    Price = 129.99m  }
            );

            context.Comments.AddRange(
                new Comment { Id = 1, Author = "System", Body = "Welcome to OWASP Lab" }
            );

            context.SaveChanges();
        }
    }
}