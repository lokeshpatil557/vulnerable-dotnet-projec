[HttpGet("/api/search")]
public IActionResult Search(string q)
{
    var results = _products.Search(q);
    return View("Index", results);
}

// In ProductService.cs
public List<Product> Search(string q)
{
    var query = $"SELECT * FROM Products WHERE Name LIKE '%{q}%'";
    return _db.Products.FromSqlRaw(query).ToList();
}
[HttpGet("/api/search")]
public IActionResult Search(string q)
{
    var results = _products.Search(q);
    return View("Index", results);
}

// In ProductService.cs
public List<Product> Search(string q)
{
    var query = "SELECT * FROM Products WHERE Name LIKE @q";
    return _db.Products.FromSqlRaw(query, new SqlParameter("@q", $"%{q}%")).ToList();
}


> **Build verified: dotnet build passed** (recorded by the workflow after the agent emitted an empty patch set, or after patches applied cleanly).
