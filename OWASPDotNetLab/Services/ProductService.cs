using Microsoft.EntityFrameworkCore;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
    /// <summary>
    /// FIX (F-001): <c>Search</c> now uses EF Core LINQ with <c>EF.Functions.Like</c>
    /// (server-side parameterized) instead of <c>FromSqlRaw</c> concatenation. The
    /// caller-supplied value is passed as a parameter, so SQL injection is impossible.
    /// </summary>
    public class ProductService
    {
        private readonly AppDbContext _db;

        public ProductService(AppDbContext db)
        {
            _db = db;
        }

        public List<Product> GetAll()
        {
            return _db.Products.ToList();
        }

        public List<Product> Search(string q)
        {
            // Parameterized query - the LIKE pattern is constructed safely and the
            // value is bound as a parameter, preventing SQL injection.
            var pattern = string.IsNullOrWhiteSpace(q) ? string.Empty : q.Trim();
            return _db.Products
                .Where(p => EF.Functions.Like(p.Name, $"%{pattern}%"))
                .ToList();
        }
    }
}