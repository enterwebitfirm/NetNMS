using System.Net;
using System.Net.Sockets;

namespace NetNMS.Security;

/// <summary>
/// SSRF validation guard blocking cloud metadata, link-local, multicast, unspecified,
/// and optionally loopback/RFC1918 addresses.
/// </summary>
public static class SsrfGuard
{
    public static bool IsSafeAddress(
        IPAddress address,
        bool allowLoopback = false,
        bool allowPrivateNetworks = false)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address))
        {
            return allowLoopback;
        }

        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();

            // 0.0.0.0/8 ("this host on this network")
            if (bytes[0] == 0)
            {
                return false;
            }

            // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
            if (bytes[0] == 169 && bytes[1] == 254)
            {
                return false;
            }

            // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
            if (bytes[0] >= 224)
            {
                return false;
            }

            // 100.64.0.0/10 (CGNAT)
            if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127)
            {
                return allowPrivateNetworks;
            }

            // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            var isPrivate = bytes[0] == 10
                || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                || (bytes[0] == 192 && bytes[1] == 168);

            return !isPrivate || allowPrivateNetworks;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal)
            {
                return false;
            }

            // fc00::/7 Unique Local Address
            var bytes = address.GetAddressBytes();
            var isUla = (bytes[0] & 0xFE) == 0xFC;
            return !isUla || allowPrivateNetworks;
        }

        return false;
    }

    public static bool IsSafeHttpUri(
        Uri uri,
        bool requireHttps = true,
        bool allowLoopback = false,
        bool allowPrivateNetworks = false)
    {
        ArgumentNullException.ThrowIfNull(uri);

        if (!uri.IsAbsoluteUri)
        {
            return false;
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

        if (requireHttps && !isHttps)
        {
            return false;
        }

        if (!isHttps && !isHttp)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (IPAddress.TryParse(uri.DnsSafeHost, out var ip))
        {
            return IsSafeAddress(ip, allowLoopback, allowPrivateNetworks);
        }

        if (string.Equals(uri.DnsSafeHost, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return allowLoopback;
        }

        return !string.IsNullOrWhiteSpace(uri.DnsSafeHost);
    }
}
