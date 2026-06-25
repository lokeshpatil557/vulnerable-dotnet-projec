using Microsoft.AspNetCore.Identity;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
    /// <summary>
    /// FIX (F-008 / F-012): Authenticate now uses <see cref="IPasswordHasher{TUser}"/>
    /// to verify hashed credentials; <c>Create</c> always sets <c>Role = "USER"</c>
    /// and <c>Balance = 0</c> server-side, never trusting client input.
    /// </summary>
    public class UserService
    {
        private readonly AppDbContext _db;
        private readonly IPasswordHasher<User> _hasher;

        public UserService(AppDbContext db, IPasswordHasher<User> hasher)
        {
            _db = db;
            _hasher = hasher;
        }

        public User Authenticate(string username, string password)
        {
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
                return null;
            var user = _db.Users.FirstOrDefault(u => u.Username == username);
            if (user == null || string.IsNullOrEmpty(user.PasswordHash))
                return null;
            var result = _hasher.VerifyHashedPassword(user, user.PasswordHash, password);
            return result == PasswordVerificationResult.Success ? user : null;
        }

        public User GetById(int id)
        {
            return _db.Users.FirstOrDefault(u => u.Id == id);
        }

        public List<User> GetAll()
        {
            return _db.Users.ToList();
        }

        /// <summary>
        /// FIX (F-012 / F-021): Mass assignment is blocked - only the supplied
        /// <paramref name="username"/>, <paramref name="password"/> and
        /// <paramref name="email"/> are accepted. <c>Role</c> is forced to "USER",
        /// <c>Balance</c> is forced to 0, and the password is hashed server-side
        /// before being persisted.
        /// FIX (R-012): Compute the next Id server-side so the InMemory store
        /// (configured with <c>ValueGeneratedNever()</c>) can persist new rows.
        /// </summary>
        public User Create(string username, string password, string email)
        {
            // R-012: explicit next-id computation because Id is ValueGeneratedNever().
            var nextId = _db.Users.Any() ? _db.Users.Max(u => u.Id) + 1 : 1;
            var user = new User
            {
                Id = nextId,
                Username = username,
                Email = email,
                Role = "USER",
                Balance = 0m
            };
            user.PasswordHash = _hasher.HashPassword(user, password ?? string.Empty);
            _db.Users.Add(user);
            _db.SaveChanges();
            return user;
        }
    }
}