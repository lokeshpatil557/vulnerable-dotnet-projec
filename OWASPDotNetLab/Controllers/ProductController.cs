using Microsoft.AspNetCore.Mvc;
using OWASPDotNetLab.Services;
using System.Collections.Generic;
using System.Text.Encodings.Web;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Product catalog endpoints.
    ///
    /// FIX (F-002): The reflected XSS in <c>Greet</c> is closed - the input is
    /// HTML-encoded via <see cref="HtmlEncoder"/> before being emitted, and the
    /// endpoint returns <c>text/plain</c> so the response cannot be rendered as
    /// active HTML even if a downstream caller embeds it in a frame.
    /// </summary>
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
            var encoded = HtmlEncoder.Default.Encode(name ?? string.Empty);
            // text/plain ensures the browser does not interpret this as HTML.
            return Content($"Hello {encoded}", "text/plain");
        }
    }
}