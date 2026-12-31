using NetNMS.Core;

namespace NetNMS.AIOps;

/// <summary>
/// Always-on deterministic incident correlator requiring zero LLM calls.
/// Groups failing nodes by their DAG root cause candidate.
/// </summary>
public static class DeterministicCorrelator
{
    public static IReadOnlyList<Incident> Correlate(
        DependencyGraph graph,
        IReadOnlySet<Guid> failingNodeIds,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(graph);
        ArgumentNullException.ThrowIfNull(failingNodeIds);

        var (roots, suppressedBy) = graph.EvaluateSuppression(failingNodeIds);
        var incidents = new List<Incident>(roots.Count);

        foreach (var rootId in roots)
        {
            var children = suppressedBy
                .Where(kvp => kvp.Value == rootId || IsUnderRoot(graph, kvp.Key, rootId))
                .Select(kvp => kvp.Key)
                .Distinct()
                .ToArray();

            var summary = children.Length == 0
                ? $"Root-cause failure detected on node {rootId:D}."
                : $"Root-cause failure on node {rootId:D}; suppressed {children.Length} downstream alert(s).";

            incidents.Add(new Incident(
                Guid.NewGuid(),
                rootId,
                AlertSeverity.Critical,
                nowUtc.ToUniversalTime(),
                children,
                summary));
        }

        return incidents;
    }

    private static bool IsUnderRoot(DependencyGraph graph, Guid nodeId, Guid rootId)
        => graph.GetDescendants(rootId).Contains(nodeId);
}
