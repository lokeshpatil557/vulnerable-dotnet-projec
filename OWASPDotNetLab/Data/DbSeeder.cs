using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using OWASPDotNetLab.Models;
using System;
using System.Collections.Generic;

namespace OWASPDotNetLab.Data
{
    public static class DbSeeder
    {
        public static void Seed(AppDbContext context, IConfiguration configuration)
        {
            var passwordHasher = new PasswordHasher<User>();

            var users = new List<User>
            {
                new User { Id = 1, Username = "alice", Password = passwordHasher.HashPassword(null, Guid.NewGuid().ToString()), Email = "alice@owasp.local", Role = "USER", Balance = 500.00m },
                new User { Id = 2, Username = "bob", Password = passwordHasher.HashPassword(null, Guid.NewGuid().ToString()), Email = "bob@owasp.local", Role = "USER", Balance = 300.00m }
            };

            var adminUsername = configuration["AdminCredentials:Username"];
            var adminPassword = configuration["AdminCredentials:Password"];

            if (!string.IsNullOrWhiteSpace(adminUsername) && !string.IsNullOrWhiteSpace(adminPassword))
            {
                users.Add(new User
                {
                    Id = 3,
                    Username = adminUsername,
                    Password = passwordHasher.HashPassword(null, adminPassword),
                    Email = "admin@owasp.local",
                    Role = "ADMIN",
                    Balance = 99999.99m
                });
            }

            context.Users.AddRange(users);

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