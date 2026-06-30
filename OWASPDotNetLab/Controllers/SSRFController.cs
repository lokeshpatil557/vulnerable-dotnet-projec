using Microsoft.AspNetCore.Mvc;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// Server-side request forgery demonstration endpoint.
    /// </summary>
    public class SSRFController : Controller
    {
        private readonly IHttpClientFactory _http;

        public SSRFController(IHttpClientFactory http)
        {
            _http = http;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpGet("/api/fetch")]
        public async Task<IActionResult> Fetch(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
                return BadRequest("url is required");

            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
                return BadRequest("url must be a valid absolute URL");

            if (uri.UserInfo.Length > 0)
                return BadRequest("embedded credentials are not allowed");

            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, System.StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, System.StringComparison.OrdinalIgnoreCase))
            {
                return BadRequest("Only HTTP and HTTPS URLs are allowed");
            }

            if (!IsAllowedHost(uri.Host))
                return BadRequest("Requested host is not allowed");

            using var client = _http.CreateClient();
            using var response = await client.GetAsync(uri);
            response.EnsureSuccessStatusCode();
            var result = await response.Content.ReadAsStringAsync();
            return Content(result, "text/plain");
        }

        private static bool IsAllowedHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            var normalizedHost = host.Trim().ToLowerInvariant();
            if (normalizedHost == "localhost" || normalizedHost == "127.0.0.1" || normalizedHost == "::1")
                return false;

            if (normalizedHost.EndsWith(".local", System.StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith(".internal", System.StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith(".localdomain", System.StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith(".lan", System.StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith(".home", System.StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith(".corp", System.StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (IPAddress.TryParse(normalizedHost, out var ipAddress))
            {
                return !IsPrivateOrReserved(ipAddress);
            }

            return true;
        }

        private static bool IsPrivateOrReserved(IPAddress ipAddress)
        {
            if (ipAddress == null)
                return true;

            if (IPAddress.IsLoopback(ipAddress))
                return true;

            if (ipAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = ipAddress.GetAddressBytes();
                return bytes[0] == 10 ||
                       (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                       (bytes[0] == 192 && bytes[1] == 168) ||
                       (bytes[0] == 169 && bytes[1] == 254);
            }

            return ipAddress.IsIPv6LinkLocal || ipAddress.IsIPv6SiteLocal || ipAddress.Equals(IPAddress.IPv6None);
        }
    }
}