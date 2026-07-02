var query = (q ?? string.Empty).Trim();
if (string.IsNullOrWhiteSpace(query) || query.Length > 50)
{
    return new List<Product>();
}
return _db.Products
    .Where(p => p.Name != null && p.Name.Contains(query))
    .ToList();
