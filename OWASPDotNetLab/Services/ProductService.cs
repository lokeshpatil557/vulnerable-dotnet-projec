using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
    /// <summary>
    /// ProductService - provides secure product lookups using parameterized queries.
    /// </summary>
    public class ProductService
    {
        private readonly AppDbContext _db;
        private readonly ILogger<ProductService> _logger;

        public ProductService(AppDbContext db, ILogger<ProductService> logger)
        {
            _db = db;
            _logger = logger;
        }

        public List<Product> GetAll()
        {
            return _db.Products.ToList();
        }

        /// <summary>
        /// Search for products by name using LINQ (safe from SQL injection).
        /// </summary>
        public List<Product> Search(string q)
        {
            // Use LINQ-to-Entities instead of raw SQL
            // This automatically parameterizes queries and prevents SQL injection
            
            if (string.IsNullOrWhiteSpace(q))
            {
                _logger.LogInformation("Product search with empty query");
                return _db.Products.ToList();
            }

            var searchTerm = q.Trim();
            _logger.LogInformation($"Product search for: {searchTerm}");
            
            return _db.Products
                .Where(p => p.Name.Contains(searchTerm))
                .ToList();
        }
    }
}