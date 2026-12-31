namespace NetNMS.Security;

public enum SnmpVersion
{
    V1,
    V2c,
    V3,
}

public enum SnmpSecurityLevel
{
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

public enum SnmpAuthAlgorithm
{
    None,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

public enum SnmpPrivAlgorithm
{
    None,
    Des,
    Aes128,
    Aes192,
    Aes256,
}

public sealed record SnmpProfilePolicy(
    SnmpVersion Version,
    SnmpSecurityLevel SecurityLevel,
    SnmpAuthAlgorithm AuthAlgorithm,
    SnmpPrivAlgorithm PrivAlgorithm);

public sealed record SnmpLegacyWaiver(
    string TargetAddress,
    DateTimeOffset ExpiresUtc,
    string IssuedByBreakGlassActor);

/// <summary>
/// Enforces mandatory SNMPv3 authPriv (SHA-256+ / AES-128+) by default.
/// Legacy v1/v2c requires an explicit, unexpired, per-node BreakGlass waiver.
/// </summary>
public static class SnmpSecurityPolicy
{
    public static readonly TimeSpan MaxWaiverDuration = TimeSpan.FromDays(30);

    public static (bool Allowed, string Reason) Validate(
        string targetAddress,
        SnmpProfilePolicy profile,
        DateTimeOffset nowUtc,
        SnmpLegacyWaiver? waiver = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetAddress);
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Version != SnmpVersion.V3)
        {
            if (waiver is not null
                && string.Equals(waiver.TargetAddress, targetAddress, StringComparison.OrdinalIgnoreCase)
                && waiver.ExpiresUtc > nowUtc
                && (waiver.ExpiresUtc - nowUtc) <= MaxWaiverDuration)
            {
                return (true, "Allowed under active time-boxed BreakGlass SNMP legacy waiver.");
            }

            return (false, "SNMPv1/v2c is disabled by default. Configure SNMPv3 authPriv or issue a time-boxed BreakGlass waiver.");
        }

        if (profile.SecurityLevel != SnmpSecurityLevel.AuthPriv)
        {
            return (false, "SNMPv3 requires authPriv security level (noAuthNoPriv and authNoPriv are blocked).");
        }

        if (profile.AuthAlgorithm is not (SnmpAuthAlgorithm.Sha256 or SnmpAuthAlgorithm.Sha384 or SnmpAuthAlgorithm.Sha512))
        {
            return (false, "SNMPv3 requires SHA-256, SHA-384, or SHA-512 authentication (MD5/SHA-1 are blocked).");
        }

        if (profile.PrivAlgorithm is not (SnmpPrivAlgorithm.Aes128 or SnmpPrivAlgorithm.Aes192 or SnmpPrivAlgorithm.Aes256))
        {
            return (false, "SNMPv3 requires AES-128, AES-192, or AES-256 privacy (DES is blocked).");
        }

        return (true, "Compliant SNMPv3 authPriv profile.");
    }
}
