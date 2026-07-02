public List<Product> GetAll()
{
    var query = _db.Products.FromSqlRaw("SELECT * FROM Products WHERE Name = {0}", name);
    return query.ToList();
}
