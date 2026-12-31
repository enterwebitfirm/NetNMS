using System.Security.Cryptography;
using System.Text;
using NetNMS.Core;

namespace NetNMS.Notifications;

public interface INotificationChannel
{
    string Name { get; }
    Task SendAsync(Incident incident, CancellationToken cancellationToken = default);
}

/// <summary>
/// Signs outbound webhook payloads using HMAC-SHA256 (X-NetNMS-Signature-256).
/// </summary>
public static class WebhookSigner
{
    public const string SignatureHeader = "X-NetNMS-Signature-256";

    public static string ComputeHeaderValue(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> payloadUtf8)
    {
        if (secretKey.Length < 16)
        {
            throw new ArgumentException("Webhook HMAC secret must be at least 128 bits (16 bytes).", nameof(secretKey));
        }

        var mac = HMACSHA256.HashData(secretKey, payloadUtf8);
        return $"sha256={Convert.ToHexStringLower(mac)}";
    }

    public static bool VerifyHeaderValue(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> payloadUtf8, string headerValue)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return false;
        }

        var expected = ComputeHeaderValue(secretKey, payloadUtf8);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(expected),
            Encoding.ASCII.GetBytes(headerValue));
    }
}
