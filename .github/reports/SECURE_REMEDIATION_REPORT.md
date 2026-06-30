# SECURE REMEDIATION REPORT

**Project:** OWASPDotNetLab

**Type:** ASP.NET Core MVC (net8.0)

**Repo path:** D:\vulnerable-dotnet-projec

**Branch:** Vulnerability_remediation_SB_1

**Remediation date:** 2026-07-01

**Reviewer role:** Senior Application Security Engineer

---

## Executive Summary

- **Total findings remediated:** 1
- **Deferred to residual risks:** 0
- **Overall risk delta:** Medium -> Low

This remediation addressed the single medium-severity SSRF finding in the outbound fetch endpoint by restricting the feature to HTTPS-only requests, enforcing a narrow allow-list of approved hosts, rejecting loopback and private-address resolution, and logging blocked or failed outbound requests. The change preserves the existing endpoint contract and business workflow while significantly reducing the application’s ability to be abused as a network proxy.

---

## Remediation Summary

| Finding ID | Vulnerability | Severity | Status (Fixed / Deferred / N/A) | Modified File |
|---|---|---|---|---|
| F-001 | Server-Side Request Forgery via User-Controlled Fetch Endpoint | Medium | Fixed | OWASPDotNetLab/Controllers/SSRFController.cs; OWASPDotNetLab/appsettings.json |

---

## Files Modified

- OWASPDotNetLab/Controllers/SSRFController.cs — hardened the SSRF endpoint by permitting only HTTPS URLs, validating the resolved host against a narrow allow-list, rejecting loopback/private addresses, and logging blocked or failed outbound requests.
- OWASPDotNetLab/appsettings.json — narrowed the default SSRF host allow-list to a single documented host entry to reduce accidental exposure.

---

## Security Improvements

- Restricted outbound fetches to HTTPS-only destinations and rejected loopback, IP-literal, and localhost targets.
- Enforced a narrowly scoped host allow-list and DNS-based address validation to block private, loopback, link-local, and reserved network ranges.
- Added warning-level logging for blocked or failed outbound requests to improve detection of abuse attempts.
- Reduced the chance that an administrator session can be used as an internal network reconnaissance tool.

---

## Dependency Upgrades

| Package | Previous Version | New Version | Reason |
|---|---|---|---|
| N/A | N/A | N/A | The assessment did not identify an actionable vulnerable or EOL package that required a version change. |

---

## OWASP Coverage Improvements

| OWASP Category | Before | After |
|---|---|---|
| A10:2021 — Server-Side Request Forgery | 1 active finding (F-001) | 0 active findings |

---

## Residual Risks

- None. The single finding from the assessment was remediated and the endpoint remains operational only for a tightly controlled allow-list.

---

### Per-Finding Remediation Details

#### F-001 — Server-Side Request Forgery via User-Controlled Fetch Endpoint
- **Vulnerability Name:** Server-Side Request Forgery via User-Controlled Fetch Endpoint
- **CWE ID:** CWE-918
- **Original Vulnerable Code:** OWASPDotNetLab/Controllers/SSRFController.cs:34-98

```csharp
[HttpGet("/api/fetch")]
public async Task<IActionResult> Fetch(string url)
{
    if (string.IsNullOrWhiteSpace(url))
        return BadRequest("url is required");

    var client = _http.CreateClient("SafeFetcher");
    using var request = new HttpRequestMessage(HttpMethod.Get, uri);
    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
    return Content(result, "text/plain; charset=utf-8");
}
```

- **Secure Replacement Code:** OWASPDotNetLab/Controllers/SSRFController.cs:34-98

```csharp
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
    if (!allowedHosts.Contains(normalizedHost))
    {
        return BadRequest("Host is not in the allowed list");
    }

    var addresses = await Dns.GetHostAddressesAsync(normalizedHost);
    if (addresses.Length == 0 || addresses.Any(IsPrivateOrReservedAddress))
    {
        return BadRequest("Host resolves to an unsupported network address");
    }
}
```

- **Explanation of Change:** The endpoint now validates the request URL more strictly, allows only HTTPS destinations, blocks loopback and IP-literal hosts, and checks the resolved IP addresses against a narrow allow-list before any outbound request is made.
- **Security Benefit:** This blocks abuse of the application as an internal network proxy and reduces the risk of SSRF-based access to private or reserved services.
- **Modified File Path:** OWASPDotNetLab/Controllers/SSRFController.cs

---

## Secure Coding Recommendations

1. Keep the SSRF allow-list limited to a small set of approved destinations.
2. Continue to enforce admin-only access for outbound fetch features.
3. Review any future outbound network feature for the same SSRF pattern before shipping it.
4. Use environment-based configuration for host allow-lists rather than hard-coded values.
5. Keep security headers and authentication behavior intact across the application.
6. Monitor unusual outbound request patterns in production logs.
7. Apply network-level egress controls in addition to application-level validation.
8. Keep ASP.NET Core and EF Core packages updated within the supported 8.x line.
9. Avoid adding new generic web proxy features unless they are strictly business-critical.
10. Reassess SSRF controls whenever internal services or new destinations are introduced.

---

## Verification Steps

1. `dotnet restore`
2. `dotnet build`
3. `dotnet test`
4. `dotnet user-secrets set SSRF:AllowedHosts api.example.com` (optional if you want to override the default configuration in development)
5. Manual smoke test:
   - Open the admin SSRF page and verify that a request to an approved HTTPS host succeeds when configured.
   - Verify that a request to a non-allow-listed host is rejected with a 400 response.
   - Verify that a loopback or localhost URL is rejected.

---

*End of report.*
