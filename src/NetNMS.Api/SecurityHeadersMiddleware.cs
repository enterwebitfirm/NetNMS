using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;

namespace NetNMS.Api;

/// <summary>
/// Enforces zero-trust HTTP response headers including per-request nonce CSP, HSTS,
/// clickjacking defense, MIME sniffing protection, and CSRF Origin validation.
/// </summary>
public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    public const string CspNonceItemKey = "NetNMS.CspNonce";
    public const string CsrfHeaderName = "X-NetNMS-CSRF";

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (IsMutatingMethod(context.Request.Method))
        {
            if (!IsSameOriginRequest(context.Request) || !context.Request.Headers.ContainsKey(CsrfHeaderName))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "application/problem+json";
                await context.Response.WriteAsync(
                    """{"title":"CSRF validation failed","status":403,"detail":"Missing X-NetNMS-CSRF header or invalid Origin."}""")
                    .ConfigureAwait(false);
                return;
            }
        }

        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        context.Items[CspNonceItemKey] = nonce;

        var headers = context.Response.Headers;
        headers["Content-Security-Policy"] =
            $"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; " +
            "img-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
        headers["X-Frame-Options"] = "DENY";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";

        await next(context).ConfigureAwait(false);
    }

    private static bool IsMutatingMethod(string method)
        => HttpMethods.IsPost(method)
            || HttpMethods.IsPut(method)
            || HttpMethods.IsPatch(method)
            || HttpMethods.IsDelete(method);

    private static bool IsSameOriginRequest(HttpRequest request)
    {
        if (!request.Headers.TryGetValue("Origin", out var originValues))
        {
            return false;
        }

        if (!Uri.TryCreate(originValues.ToString(), UriKind.Absolute, out var originUri))
        {
            return false;
        }

        var expectedHost = request.Host.Host;
        var expectedPort = request.Host.Port ?? (request.IsHttps ? 443 : 80);
        return string.Equals(originUri.Scheme, request.Scheme, StringComparison.OrdinalIgnoreCase)
            && string.Equals(originUri.Host, expectedHost, StringComparison.OrdinalIgnoreCase)
            && originUri.Port == expectedPort;
    }
}
