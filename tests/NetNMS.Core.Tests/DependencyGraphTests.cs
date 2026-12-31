using NetNMS.AIOps;
using NetNMS.Core;
using Xunit;

namespace NetNMS.Core.Tests;

public sealed class DependencyGraphTests
{
    [Fact]
    public void TryAddDependency_RejectsSelfLoopAndCycles()
    {
        var graph = new DependencyGraph();
        var core = Guid.NewGuid();
        var dist = Guid.NewGuid();
        var access = Guid.NewGuid();

        Assert.False(graph.TryAddDependency(core, core));
        Assert.True(graph.TryAddDependency(core, dist));
        Assert.True(graph.TryAddDependency(dist, access));
        Assert.False(graph.TryAddDependency(access, core));
    }

    [Fact]
    public void EvaluateSuppression_SuppressesDownstreamNodesUnderFailingRoot()
    {
        var graph = new DependencyGraph();
        var core = Guid.NewGuid();
        var switchA = Guid.NewGuid();
        var server1 = Guid.NewGuid();
        var unrelated = Guid.NewGuid();

        graph.TryAddDependency(core, switchA);
        graph.TryAddDependency(switchA, server1);

        var failing = new HashSet<Guid> { core, switchA, server1, unrelated };
        var (roots, suppressedBy) = graph.EvaluateSuppression(failing);

        Assert.Equal(2, roots.Count);
        Assert.Contains(core, roots);
        Assert.Contains(unrelated, roots);
        Assert.Equal(core, suppressedBy[switchA]);
        Assert.Equal(switchA, suppressedBy[server1]);
    }

    [Fact]
    public void DeterministicCorrelator_GroupsChildrenUnderSingleRootIncident()
    {
        var graph = new DependencyGraph();
        var root = Guid.NewGuid();
        var child1 = Guid.NewGuid();
        var child2 = Guid.NewGuid();
        graph.TryAddDependency(root, child1);
        graph.TryAddDependency(child1, child2);

        var incidents = DeterministicCorrelator.Correlate(
            graph,
            new HashSet<Guid> { root, child1, child2 },
            DateTimeOffset.UtcNow);

        var incident = Assert.Single(incidents);
        Assert.Equal(root, incident.RootNodeId);
        Assert.Equal(2, incident.SuppressedNodeIds.Count);
        Assert.Contains(child1, incident.SuppressedNodeIds);
        Assert.Contains(child2, incident.SuppressedNodeIds);
    }
}
