using OWASPDotNetLab.Data;
using OWASPDotNetLab.Models;
using System.Collections.Generic;
using System.Linq;

namespace OWASPDotNetLab.Services
{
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
            var query = (q ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(query) || query.Length > 50)
            {
                return new List<Product>();
            }

            return _db.Products
                .Where(p => p.Name != null && p.Name.Contains(query))
                .ToList();
        }
    }
}