namespace NetNMS.Core;

public enum ProtocolType
{
    Icmp,
    Tcp,
    Http,
    Https,
    SnmpV3,
    SnmpV2cLegacyWaiver,
    WmiCim,
    SyslogTls,
    NetFlowV9,
    Ipfix,
}

public enum NodeStatus
{
    Unknown,
    Healthy,
    Degraded,
    Down,
    Suppressed,
    Maintenance,
}

public enum AlertSeverity
{
    Info,
    Warning,
    Critical,
}

public sealed record NetworkNode(
    Guid Id,
    string Hostname,
    string Address,
    NodeStatus Status,
    Guid? CredentialSecretId = null,
    bool InMaintenance = false);

public sealed record SensorDefinition(
    Guid Id,
    Guid NodeId,
    string Name,
    ProtocolType Protocol,
    TimeSpan Interval,
    int? Port = null,
    string? TargetPathOrOid = null);

public sealed record MetricSample(
    Guid SensorId,
    DateTimeOffset TimestampUtc,
    double Value,
    NodeStatus Status,
    string? Detail = null);

public sealed record Incident(
    Guid Id,
    Guid RootNodeId,
    AlertSeverity Severity,
    DateTimeOffset OpenedUtc,
    IReadOnlyCollection<Guid> SuppressedNodeIds,
    string Summary);
