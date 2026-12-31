using System.Text;

namespace NetNMS.Receivers;

public sealed record SyslogMessage(
    int Priority,
    int Version,
    string Timestamp,
    string Hostname,
    string AppName,
    string Message);

/// <summary>
/// Bounded RFC 5424 Syslog frame parser enforcing max message size (8 KB) to prevent DoS.
/// </summary>
public static class SyslogParser
{
    public const int MaxMessageBytes = 8192;

    public static bool TryParseRfc5424(ReadOnlySpan<byte> rawUtf8, out SyslogMessage? message)
    {
        message = null;
        if (rawUtf8.IsEmpty || rawUtf8.Length > MaxMessageBytes)
        {
            return false;
        }

        var text = Encoding.UTF8.GetString(rawUtf8).TrimEnd('\r', '\n');
        if (!text.StartsWith('<'))
        {
            return false;
        }

        var closeIdx = text.IndexOf('>');
        if (closeIdx <= 1 || closeIdx > 4)
        {
            return false;
        }

        if (!int.TryParse(text.AsSpan(1, closeIdx - 1), out var priority) || priority < 0 || priority > 191)
        {
            return false;
        }

        var rest = text[(closeIdx + 1)..];
        var parts = rest.Split(' ', 7, StringSplitOptions.None);
        if (parts.Length < 6 || !int.TryParse(parts[0], out var version) || version != 1)
        {
            return false;
        }

        var body = parts.Length == 7 ? parts[6] : string.Empty;
        message = new SyslogMessage(priority, version, parts[1], parts[2], parts[3], body);
        return true;
    }
}
