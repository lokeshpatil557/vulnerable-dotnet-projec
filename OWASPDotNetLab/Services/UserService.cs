using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
    /// <summary>
    /// UserService - provides secure user authentication and management.
    /// Passwords are hashed using ASP.NET Identity's PasswordHasher.
    /// </summary>
    public class UserService
    {
        private readonly AppDbContext _db;
        private readonly PasswordHasher<User> _hasher;
        private readonly ILogger<UserService> _logger;

        public UserService(AppDbContext db, ILogger<UserService> logger)
        {
            _db = db;
            _hasher = new PasswordHasher<User>();
            _logger = logger;
        }

        /// <summary>
        /// Authenticates a user by verifying their hashed password.
        /// </summary>
        public User Authenticate(string username, string password)
        {
            // Get user from database
            var user = _db.Users.FirstOrDefault(u => u.Username == username);
            
            if (user == null)
            {
                _logger.LogWarning($"Login attempt for non-existent user: {username}");
                return null;
            }

            // Verify hashed password using PasswordHasher
            var verificationResult = _hasher.VerifyHashedPassword(user, user.Password, password);
            
            if (verificationResult == PasswordVerificationResult.Failed)
            {
                _logger.LogWarning($"Failed login attempt for user: {username}");
                return null;
            }

            // Re-hash if algorithm has been upgraded
            if (verificationResult == PasswordVerificationResult.SuccessRehashNeeded)
            {
                user.Password = _hasher.HashPassword(user, password);
                _db.SaveChanges();
                _logger.LogInformation($"Password rehashed for user: {username}");
            }

            _logger.LogInformation($"Successful login for user: {username}");
            return user;
        }

        public User GetById(int id)
        {
            var user = _db.Users.FirstOrDefault(u => u.Id == id);
            if (user != null)
            {
                // Never return hashed password to callers
                user.Password = null;
            }
            return user;
        }

        public List<User> GetAll()
        {
            var users = _db.Users.ToList();
            foreach (var user in users)
            {
                // Never return hashed passwords
                user.Password = null;
            }
            return users;
        }

        /// <summary>
        /// Creates a new user with hashed password.
        /// </summary>
        public User Create(User user)
        {
            if (string.IsNullOrEmpty(user.Password))
            {
                throw new ArgumentException("Password cannot be empty");
            }

            // Hash password before storing
            user.Password = _hasher.HashPassword(user, user.Password);
            
            _db.Users.Add(user);
            _db.SaveChanges();
            
            _logger.LogInformation($"New user created: {user.Username}");
            return user;
        }
    }
}