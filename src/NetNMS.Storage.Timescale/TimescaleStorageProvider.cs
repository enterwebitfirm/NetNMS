using NetNMS.Core;

namespace NetNMS.Storage.Timescale;

/// <summary>
/// Pluggable PostgreSQL/TimescaleDB provider scaffold for v2.0 deployments (>500 nodes).
/// </summary>
public sealed class TimescaleStorageProvider : IStorageProvider
{
    public Task InitializeAsync(CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0; use SqliteStorageProvider for v1.0.");

    public Task UpsertNodeAsync(NetworkNode node, CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0.");

    public Task<NetworkNode?> GetNodeAsync(Guid id, CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0.");

    public Task<IReadOnlyList<NetworkNode>> ListNodesAsync(CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0.");

    public Task AppendMetricAsync(MetricSample sample, CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0.");

    public Task<IReadOnlyList<MetricSample>> GetRecentMetricsAsync(
        Guid sensorId,
        int limit,
        CancellationToken cancellationToken = default)
        => throw new NotSupportedException("TimescaleDB provider is scheduled for v2.0.");

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
