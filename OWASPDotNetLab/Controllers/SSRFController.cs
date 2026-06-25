using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace OWASPDotNetLab.Controllers
{
    /// <summary>
    /// SSRF demonstration endpoint.
    ///
    /// FIX (F-004):
    ///  - scheme allow-list (https only by default; http optional via configuration)
    ///  - host allow-list (configurable; defaults to empty - explicit allow-list required)
    ///  - DNS resolution check covering IPv4 + IPv6 ranges (RFC1918, link-local,
    ///    loopback, multicast, CGNAT, cloud-metadata, IPv6 unique-local,
    ///    link-local, IPv6 loopback, IPv6-mapped IPv4)
    ///  - TOCTOU mitigation: the resolved IP is pinned to a SocketsHttpHandler
    ///    ConnectCallback which re-validates the address before connect
    ///  - auto-redirect disabled on the underlying handler with re-validation
    ///
    /// FIX (R-003): The query string is stripped from the URL before logging so
    /// that URL-embedded credentials or tokens never reach the log sinks.
    /// </summary>
    public class SSRFController : Controller
    {
        private readonly IHttpClientFactory _http;
        private readonly ILogger<SSRFController> _logger;
        private readonly IConfiguration _config;

        public SSRFController(IHttpClientFactory http,
                              ILogger<SSRFController> logger,
                              IConfiguration config)
        {
            _http = http;
            _logger = logger;
            _config = config;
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

            if (!Uri.TryCreate(url, UriKind.Absolute, out var target))
                return BadRequest("Invalid URL.");

            // 1) Scheme allow-list
            var allowedSchemes = _config.GetSection("SSRF:AllowedSchemes").Get<string[]>()
                                 ?? new[] { "https" };
            if (!allowedSchemes.Contains(target.Scheme, StringComparer.OrdinalIgnoreCase))
                return BadRequest("Scheme not allowed.");

            // 2) Host allow-list (explicit list of permitted FQDNs)
            var allowedHosts = _config.GetSection("SSRF:AllowedHosts").Get<string[]>()
                               ?? Array.Empty<string>();
            if (allowedHosts.Length == 0 ||
                !allowedHosts.Contains(target.Host, StringComparer.OrdinalIgnoreCase))
                return BadRequest("Host not in allow-list.");

            // 3) Resolve and validate all addresses. Reject if any resolved
            //    address is in a disallowed range (loopback, link-local,
            //    multicast, RFC1918, CGNAT, cloud-metadata, IPv6 ranges).
            var addresses = await Dns.GetHostAddressesAsync(target.Host);
            if (addresses == null || addresses.Length == 0)
                return BadRequest("Could not resolve host.");

            IPAddress pinnedAddress = null;
            foreach (var addr in addresses)
            {
                if (IsDisallowedAddress(addr))
                    return BadRequest("Resolved address is in a blocked range.");

                if (pinnedAddress == null)
                    pinnedAddress = addr;
            }

            // F-004 TOCTOU mitigation: build a handler that pins the resolved
            // IP via SocketsHttpHandler.ConnectCallback so the OS cannot
            // resolve a different IP between the controller's check and the
            // socket connect (DNS rebinding).
            var handler = new PinnedAndRedirectBlockingHandler(_logger, pinnedAddress);
            var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };

            try
            {
                using var resp = await client.GetAsync(target);
                var body = await resp.Content.ReadAsStringAsync();
                // R-003: never log the raw URL (query strings can carry secrets).
                _logger.LogInformation("SSRF fetched {Host} ({Status})", target.Host, (int)resp.StatusCode);
                return Content(body, "text/plain");
            }
            catch (Exception ex)
            {
                // R-003: log host + path only, never the query string.
                var safePath = target.AbsolutePath ?? "/";
                _logger.LogWarning(ex, "SSRF fetch failed for {Host}{Path}", target.Host, safePath);
                return BadRequest("Fetch failed.");
            }
        }

        /// <summary>
        /// F-004: covers IPv4 and IPv6. Rejects loopback, link-local, RFC1918,
        /// CGNAT, cloud-metadata, IPv6 loopback, IPv6 unique-local (fc00::/7),
        /// IPv6 link-local (fe80::/10), and IPv4-mapped IPv6 in private ranges.
        /// </summary>
        private static bool IsDisallowedAddress(IPAddress addr)
        {
            if (addr.IsIPv4MappedToIPv6)
            {
                // Normalise IPv4-mapped IPv6 (::ffff:a.b.c.d) so the IPv4
                // checks below catch SSRF attempts that use the IPv6 form.
                addr = addr.MapToIPv4();
            }

            if (IPAddress.IsLoopback(addr)) return true;

            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = addr.GetAddressBytes();
                // 169.254.0.0/16 (link-local + cloud metadata 169.254.169.254 / 169.254.170.2)
                if (b[0] == 169 && b[1] == 254) return true;
                // 127.0.0.0/8 (loopback - safety net for IsLoopback false negatives)
                if (b[0] == 127) return true;
                // 10.0.0.0/8
                if (b[0] == 10) return true;
                // 172.16.0.0/12
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                // 192.168.0.0/16
                if (b[0] == 192 && b[1] == 168) return true;
                // 0.0.0.0/8
                if (b[0] == 0) return true;
                // 100.64.0.0/10 (CGNAT)
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
                // 224.0.0.0/4 (multicast)
                if (b[0] >= 224 && b[0] <= 239) return true;
                return false;
            }

            if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = addr.GetAddressBytes();
                // ::1/128 - loopback (IsLoopback should catch this, safety net)
                if (IPAddress.IsLoopback(addr)) return true;
                // fe80::/10 - link-local
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
                // fc00::/7 - unique local addresses
                if ((b[0] & 0xFE) == 0xFC) return true;
                // ff00::/8 - multicast
                if (b[0] == 0xFF) return true;
                // ::ffff:0:0/96 - IPv4-mapped IPv6 (already normalised above,
                // safety net)
                if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0
                    && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
                    && b[8] == 0 && b[9] == 0 && b[10] == 0xFF && b[11] == 0xFF)
                    return IsDisallowedAddress(new IPAddress(new byte[] { b[12], b[13], b[14], b[15] }));
                // 64:ff9b::/96 - well-known NAT64 prefix
                if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B
                    && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
                    && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
                    return true;
                return false;
            }

            // Unknown address family - deny by default
            return true;
        }

        /// <summary>
        /// F-004: SocketsHttpHandler that pins the connect to a pre-validated
        /// IP and disables redirects. Pinning the IP closes the DNS-rebinding
        /// TOCTOU window because the kernel never re-resolves the hostname.
        /// </summary>
        private sealed class PinnedAndRedirectBlockingHandler : HttpClientHandler
        {
            private readonly ILogger _logger;
            private readonly IPAddress _pinnedAddress;

            public PinnedAndRedirectBlockingHandler(ILogger logger, IPAddress pinnedAddress)
            {
                _logger = logger;
                _pinnedAddress = pinnedAddress;
                AllowAutoRedirect = false;
            }

            protected override async Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var socketHandler = new SocketsHttpHandler
                {
                    AllowAutoRedirect = false
                };
                socketHandler.ConnectCallback = async (context, ct) =>
                {
                    // Re-validate the IP just before connect. This is the
                    // belt-and-braces closure on the TOCTOU window.
                    if (IsDisallowedAddress(_pinnedAddress))
                        throw new HttpRequestException("Pinned IP is in a blocked range.");

                    using var socket = new Socket(_pinnedAddress.AddressFamily,
                                                  SocketType.Stream, ProtocolType.Tcp);
                    await socket.ConnectAsync(new IPEndPoint(_pinnedAddress, context.DnsEndPoint.Port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                };

                using var noRedirectClient = new HttpClient(socketHandler) { Timeout = TimeSpan.FromSeconds(10) };
                var resp = await noRedirectClient.SendAsync(request, cancellationToken);

                if ((int)resp.StatusCode >= 300 && (int)resp.StatusCode < 400)
                {
                    var location = resp.Headers.Location;
                    if (location != null)
                    {
                        var next = location.IsAbsoluteUri
                            ? location
                            : new Uri(request.RequestUri!, location);
                        // R-003: log host only, never the full URL.
                        _logger.LogWarning("SSRF redirect attempt to {Host} - blocking.", next.Host);
                        resp.Dispose();
                        return new HttpResponseMessage(System.Net.HttpStatusCode.Forbidden)
                        {
                            Content = new StringContent("Redirect blocked.")
                        };
                    }
                }
                return resp;
            }
        }
    }
}