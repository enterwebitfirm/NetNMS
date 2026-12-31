using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace NetNMS.Api;

public static class NetNmsApiEndpoints
{
    public static IEndpointRouteBuilder MapNetNmsEndpoints(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // Minimal anonymous liveness probe (no version, hostname, or internal details leaked).
        endpoints.MapGet("/health/live", () => Results.Ok(new { status = "ok" }));

        var v1 = endpoints.MapGroup("/api/v1");
        v1.MapGet("/system/status", () => Results.Ok(new
        {
            service = "netnms",
            securityPosture = "zero-trust-p0",
            tlsRequired = "1.3",
            snmpDefault = "v3-authPriv",
        }));

        return endpoints;
    }
}
