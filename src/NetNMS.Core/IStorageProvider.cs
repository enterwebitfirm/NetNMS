namespace NetNMS.Core;

public interface IStorageProvider : IAsyncDisposable
{
    Task InitializeAsync(CancellationToken cancellationToken = default);
    Task UpsertNodeAsync(NetworkNode node, CancellationToken cancellationToken = default);
    Task<NetworkNode?> GetNodeAsync(Guid id, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<NetworkNode>> ListNodesAsync(CancellationToken cancellationToken = default);
    Task AppendMetricAsync(MetricSample sample, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<MetricSample>> GetRecentMetricsAsync(
        Guid sensorId,
        int limit,
        CancellationToken cancellationToken = default);
}
