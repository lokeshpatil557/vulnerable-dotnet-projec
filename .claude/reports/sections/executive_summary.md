# Executive Summary
### Project: OWASPDotNetLab
### Type: ASP.NET Core Web API / MVC / Razor Pages / minimal API
### Repository path: OWASPDotNetLab
### Branch: main
### Assessment type: SAST — assessment only
### Assessment date: 2023-12-01
### Reviewer role: Senior Application Security Engineer

This assessment reviewed the OWASPDotNetLab repository, specifically the OWASPDotNetLab project, which is an ASP.NET Core Web API / MVC / Razor Pages / minimal API application. The methodology applied included a comprehensive static application security review of the .NET codebase, focusing on the following categories: Injection, Cross-Site Scripting, Authentication, Authorization, Security Misconfiguration, Sensitive Data Exposure, Cryptographic Issues, File Handling, Deserialization, API Security, and SSRF.

The risk posture of the OWASPDotNetLab application is concerning, with multiple critical and high-severity findings identified. The application's security misconfigurations, lack of proper authentication and authorization, and insecure coding practices pose a significant risk to the confidentiality, integrity, and availability of the application and its data.

### Finding counts by severity:
- Critical: 2
- High: 4
- Medium: 2
- Low: 2
- Total findings: 10
~~~
