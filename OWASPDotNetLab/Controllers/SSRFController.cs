using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    [Authorize(Roles = "ADMIN")]
    public class SSRFController : Controller
    {
        private readonly IHttpClientFactory _http;
        private readonly IConfiguration _config;
        private readonly ILogger<SSRFController> _logger;

        public SSRFController(IHttpClientFactory http, IConfiguration config, ILogger<SSRFController> logger)
        {
            _http = http;
            _config = config;
            _logger = logger;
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

            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                uri.Scheme != Uri.UriSchemeHttps)
            {
                return BadRequest("Only https URLs are allowed");
            }

            var normalizedHost = uri.IdnHost.Trim().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(normalizedHost) ||
                uri.IsLoopback ||
                uri.HostNameType != UriHostNameType.Dns ||
                IPAddress.TryParse(normalizedHost, out _) ||
                normalizedHost.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                return BadRequest("Loopback, IP literals, and invalid hostnames are not allowed");
            }

            var allowedHosts = GetAllowedHosts();
            if (allowedHosts.Count == 0)
            {
                _logger.LogWarning("Outbound fetch blocked because no SSRF hosts are configured.");
                return BadRequest("Outbound fetch is not configured for this environment");
            }

            if (!allowedHosts.Contains(normalizedHost))
            {
                _logger.LogWarning("Blocked outbound fetch for host {Host}", normalizedHost);
                return BadRequest("Host is not in the allowed list");
            }

            try
            {
                var addresses = await Dns.GetHostAddressesAsync(normalizedHost);
                if (addresses.Length == 0 || addresses.Any(IsPrivateOrReservedAddress))
                {
                    return BadRequest("Host resolves to an unsupported network address");
                }
            }
            catch (SocketException)
            {
                return BadRequest("Host could not be resolved");
            }

            try
            {
                var client = _http.CreateClient("SafeFetcher");
                client.Timeout = TimeSpan.FromSeconds(10);

                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
                response.EnsureSuccessStatusCode();

                var result = await response.Content.ReadAsStringAsync();
                return Content(result, "text/plain; charset=utf-8");
            }
            catch (HttpRequestException ex)
            {
                _logger.LogWarning(ex, "Outbound fetch failed for host {Host}", normalizedHost);
                return StatusCode(StatusCodes.Status502BadGateway, "The upstream request failed");
            }
        }

        private IReadOnlyCollection<string> GetAllowedHosts()
        {
            return (_config["SSRF:AllowedHosts"] ?? string.Empty)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(host => !string.IsNullOrWhiteSpace(host))
                .Select(host => host.Trim().ToLowerInvariant())
                .Where(host => !host.Contains("://", StringComparison.Ordinal))
                .ToArray();
        }

        private static bool IsPrivateOrReservedAddress(IPAddress address)
        {
            if (IPAddress.IsLoopback(address))
                return true;

            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                var bytes = address.GetAddressBytes();
                return bytes[0] switch
                {
                    10 => true,
                    127 => true,
                    169 when bytes[1] == 254 => true,
                    172 when bytes[1] >= 16 && bytes[1] <= 31 => true,
                    192 when bytes[1] == 168 => true,
                    _ => false
                };
            }

            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast || address.IsIPv6Teredo;
            }

            return false;
        }
    }
}