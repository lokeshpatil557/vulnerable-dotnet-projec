using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Models;
using OWASPDotNetLab.Services;
using System;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Security.Claims;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// User profile endpoints.
    ///
    /// FIX (F-011 / F-015 / F-021):
    ///  - <c>/api/user/{id}</c> requires <c>[Authorize]</c> and returns a
    ///    <see cref="UserViewModel"/> that excludes <c>PasswordHash</c>;
    ///  - <c>/api/profile/{id}</c> compares the route id with
    ///    <c>User.FindFirstValue(ClaimTypes.NameIdentifier)</c> and rejects
    ///    mismatches (resource-based authorization, IDOR closure);
    ///  - <c>/Users</c> requires <c>ADMIN</c> and renders only safe columns.
    /// </summary>
    [Authorize]
    public class UserController : Controller
    {
        private readonly UserService _users;

        public UserController(UserService users)
        {
            _users = users;
        }

        [Authorize(Roles = "ADMIN")]
        public IActionResult Index()
        {
            // FIX (F-015): Only the admin role can see the user list, and the view
            // is updated to render only safe columns (no password).
            var all = _users.GetAll().Select(u => new UserViewModel
            {
                Id = u.Id,
                Username = u.Username,
                Email = u.Email,
                Role = u.Role,
                Balance = u.Balance
            }).ToList();
            return View(all);
        }

        [HttpGet("/api/profile/{id}")]
        public IActionResult Profile(int id)
        {
            var currentIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(currentIdClaim, out var currentId))
                return Unauthorized();

            // FIX (F-011): Owners can see their own profile; admins can see any.
            if (id != currentId && !User.IsInRole("ADMIN"))
            {
                return Forbid();
            }

            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(new UserViewModel
            {
                Id = user.Id,
                Username = user.Username,
                Email = user.Email,
                Role = user.Role,
                Balance = user.Balance
            });
        }

        [HttpGet("/api/user/{id}")]
        public IActionResult GetUser(int id)
        {
            var currentIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(currentIdClaim, out var currentId))
                return Unauthorized();

            if (id != currentId && !User.IsInRole("ADMIN"))
                return Forbid();

            var user = _users.GetById(id);
            if (user == null) return NotFound();
            return Ok(new UserViewModel
            {
                Id = user.Id,
                Username = user.Username,
                Email = user.Email,
                Role = user.Role,
                Balance = user.Balance
            });
        }
    }

    /// <summary>
    /// FIX (F-021): API view-model that explicitly excludes the password hash.
    /// </summary>
    public class UserViewModel
    {
        public int Id { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
        public string Role { get; set; }
        public decimal Balance { get; set; }
    }
}