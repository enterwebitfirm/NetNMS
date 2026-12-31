using System.Text.RegularExpressions;

namespace NetNMS.AIOps;

/// <summary>
/// Mandatory secret/PII redaction proxy invoked before any telemetry leaves NetNMS
/// for an opt-in external LLM triage provider. Uses NonBacktracking regexes with timeouts.
/// </summary>
public static partial class SecretRedactionProxy
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(50);

    public static string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var output = PemBlockRegex().Replace(input, "[REDACTED_PRIVATE_KEY]");
        output = BearerRegex().Replace(output, "Bearer [REDACTED_TOKEN]");
        output = KeyValueSecretRegex().Replace(output, "$1=[REDACTED_SECRET]");
        output = OpenAiKeyRegex().Replace(output, "[REDACTED_API_KEY]");
        return output;
    }

    public static string WrapUntrustedTelemetry(string redactedJson)
    {
        ArgumentNullException.ThrowIfNull(redactedJson);
        return $"""
            <UNTRUSTED_TELEMETRY_DATA>
            {redactedJson}
            </UNTRUSTED_TELEMETRY_DATA>
            """;
    }

    [GeneratedRegex("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", RegexOptions.NonBacktracking, matchTimeoutMilliseconds: 50)]
    private static partial Regex PemBlockRegex();

    [GeneratedRegex("Bearer\\s+[A-Za-z0-9._~+/=-]{8,}", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: 50)]
    private static partial Regex BearerRegex();

    [GeneratedRegex("(password|passwd|secret|token|authKey|privKey|api[_-]?key)\\s*[:=]\\s*[^\\s,;\"'}]+", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, matchTimeoutMilliseconds: 50)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex("\\bsk-[A-Za-z0-9_-]{16,}\\b", RegexOptions.NonBacktracking, matchTimeoutMilliseconds: 50)]
    private static partial Regex OpenAiKeyRegex();

    // Retained to document explicit policy timeout even when source-generated.
    public static TimeSpan ConfiguredTimeout => RegexTimeout;
}
