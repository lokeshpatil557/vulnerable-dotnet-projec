using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Services;
using System.Collections.Generic;
using System.Text.Encodings.Web;

namespace OWASPDotNetLab.Controllers
{
    public class ProductController : Controller
    {
        private readonly ProductService _products;

        public ProductController(ProductService products)
        {
            _products = products;
        }

        public IActionResult Index()
        {
            var items = _products.GetAll();
            return View(items);
        }

        [HttpGet("/api/search")]
        public IActionResult Search(string q)
        {
            var results = _products.Search(q ?? string.Empty);
            return View("Index", results);
        }

        [HttpGet("/api/greet")]
        public IActionResult Greet(string name)
        {
            var safeName = HtmlEncoder.Default.Encode(name ?? string.Empty);
            return Content($"<h1>Hello {safeName}</h1>", "text/html");
        }
    }
}