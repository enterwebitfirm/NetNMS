using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetNMS.Core;
using NetNMS.Security;
using SensorProtocol = NetNMS.Core.ProtocolType;

namespace NetNMS.Collectors;

public interface ISensorCollector
{
    SensorProtocol Protocol { get; }
    Task<MetricSample> CollectAsync(NetworkNode node, SensorDefinition sensor, CancellationToken cancellationToken);
}

/// <summary>
/// Zero-shell native ICMP collector backed by OS ICMP APIs (iphlpapi.dll on Windows).
/// </summary>
public sealed class IcmpCollector : ISensorCollector
{
    public SensorProtocol Protocol => SensorProtocol.Icmp;

    public async Task<MetricSample> CollectAsync(
        NetworkNode node,
        SensorDefinition sensor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(sensor);

        cancellationToken.ThrowIfCancellationRequested();

        using var ping = new Ping();
        var reply = await ping.SendPingAsync(node.Address, timeout: TimeSpan.FromSeconds(3), cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return reply.Status == IPStatus.Success
            ? new MetricSample(sensor.Id, DateTimeOffset.UtcNow, reply.RoundtripTime, NodeStatus.Healthy, "ICMP echo reply")
            : new MetricSample(sensor.Id, DateTimeOffset.UtcNow, -1, NodeStatus.Down, $"ICMP status: {reply.Status}");
    }
}

/// <summary>
/// Zero-shell native TCP connect latency collector.
/// </summary>
public sealed class TcpCollector : ISensorCollector
{
    public SensorProtocol Protocol => SensorProtocol.Tcp;

    public async Task<MetricSample> CollectAsync(
        NetworkNode node,
        SensorDefinition sensor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(sensor);

        if (sensor.Port is null or < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(sensor), "TCP port must be between 1 and 65535.");
        }

        var started = DateTimeOffset.UtcNow;
        using var tcp = new TcpClient();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));

        try
        {
            await tcp.ConnectAsync(node.Address, sensor.Port.Value, timeoutCts.Token).ConfigureAwait(false);
            var elapsedMs = (DateTimeOffset.UtcNow - started).TotalMilliseconds;
            return new MetricSample(sensor.Id, DateTimeOffset.UtcNow, elapsedMs, NodeStatus.Healthy, "TCP connect succeeded");
        }
        catch (SocketException ex)
        {
            return new MetricSample(sensor.Id, DateTimeOffset.UtcNow, -1, NodeStatus.Down, $"TCP socket error: {ex.SocketErrorCode}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new MetricSample(sensor.Id, DateTimeOffset.UtcNow, -1, NodeStatus.Down, "TCP connect timeout");
        }
    }
}

/// <summary>
/// Policy-enforced SNMPv3 collector facade. Always rejects non-authPriv or legacy v1/v2c
/// unless an unexpired BreakGlass waiver is supplied.
/// </summary>
public sealed class SnmpPolicyValidator
{
    public static void EnsureCompliantOrThrow(
        string targetAddress,
        SnmpProfilePolicy profile,
        DateTimeOffset nowUtc,
        SnmpLegacyWaiver? waiver = null)
    {
        var (allowed, reason) = SnmpSecurityPolicy.Validate(targetAddress, profile, nowUtc, waiver);
        if (!allowed)
        {
            throw new InvalidOperationException($"SNMP policy violation for '{targetAddress}': {reason}");
        }
    }
}
