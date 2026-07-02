using Microsoft.AspNetCore.Identity;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
    public class UserService
    { 
        private readonly AppDbContext _db;
        private readonly PasswordHasher<User> _passwordHasher = new();

        public UserService(AppDbContext db)
        {
            _db = db;
        }

        public User Authenticate(string username, string password)
        {
            if (string.IsNullOrWhiteSpace(username) || !IsPasswordAcceptable(password))
            {
                return null;
            }

            var user = _db.Users.FirstOrDefault(u => u.Username == username);
            if (user == null || string.IsNullOrWhiteSpace(password))
            {
                return null;
            }

            var result = _passwordHasher.VerifyHashedPassword(user, user.Password, password);
            return result == PasswordVerificationResult.Success || result == PasswordVerificationResult.SuccessRehashNeeded ? user : null;
        }

        public User GetById(int id)
        {
            return _db.Users.FirstOrDefault(u => u.Id == id);
        }

        public List<User> GetAll()
        {
            return _db.Users.ToList();
        }

        public User Create(User user)
        {
            if (user == null) throw new ArgumentNullException(nameof(user));
            if (!IsPasswordAcceptable(user.Password))
            {
                return null;
            }

            user.Password = _passwordHasher.HashPassword(user, user.Password ?? string.Empty);
            user.Role = string.IsNullOrWhiteSpace(user.Role) ? "USER" : user.Role;

            _db.Users.Add(user);
            _db.SaveChanges();
            return user;
        }

        private static bool IsPasswordAcceptable(string password)
        {
            return !string.IsNullOrWhiteSpace(password) && password.Length >= 8;
        }
    }
}