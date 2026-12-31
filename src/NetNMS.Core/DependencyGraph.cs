namespace NetNMS.Core;

/// <summary>
/// Cycle-free directed acyclic graph (DAG) representing parent/child network dependencies
/// for upstream outage suppression.
/// </summary>
public sealed class DependencyGraph
{
    private readonly Dictionary<Guid, HashSet<Guid>> _childrenByParent = [];
    private readonly Dictionary<Guid, HashSet<Guid>> _parentsByChild = [];

    /// <summary>
    /// Adds a directed edge parent -&gt; child. Returns false if the edge would introduce a cycle.
    /// </summary>
    public bool TryAddDependency(Guid parentId, Guid childId)
    {
        if (parentId == childId || WouldCreateCycle(parentId, childId))
        {
            return false;
        }

        if (!_childrenByParent.TryGetValue(parentId, out var children))
        {
            children = [];
            _childrenByParent[parentId] = children;
        }

        if (!_parentsByChild.TryGetValue(childId, out var parents))
        {
            parents = [];
            _parentsByChild[childId] = parents;
        }

        children.Add(childId);
        parents.Add(parentId);
        return true;
    }

    public IReadOnlySet<Guid> GetDescendants(Guid rootId)
    {
        var visited = new HashSet<Guid>();
        var stack = new Stack<Guid>();
        stack.Push(rootId);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (!_childrenByParent.TryGetValue(current, out var children))
            {
                continue;
            }

            foreach (var child in children)
            {
                if (visited.Add(child))
                {
                    stack.Push(child);
                }
            }
        }

        return visited;
    }

    /// <summary>
    /// Given the set of currently failing nodes, partitions them into root-cause candidates
    /// and nodes suppressed by a failing ancestor.
    /// </summary>
    public (IReadOnlySet<Guid> RootCauses, IReadOnlyDictionary<Guid, Guid> SuppressedBy) EvaluateSuppression(
        IReadOnlySet<Guid> failingNodeIds)
    {
        var suppressed = new Dictionary<Guid, Guid>();
        var roots = new HashSet<Guid>();

        foreach (var nodeId in failingNodeIds)
        {
            var failingAncestor = FindNearestFailingAncestor(nodeId, failingNodeIds);
            if (failingAncestor.HasValue)
            {
                suppressed[nodeId] = failingAncestor.Value;
            }
            else
            {
                roots.Add(nodeId);
            }
        }

        return (roots, suppressed);
    }

    private bool WouldCreateCycle(Guid parentId, Guid childId)
    {
        // Adding parent -> child creates a cycle iff parent is reachable from child.
        var descendants = GetDescendants(childId);
        return descendants.Contains(parentId);
    }

    private Guid? FindNearestFailingAncestor(Guid nodeId, IReadOnlySet<Guid> failingNodeIds)
    {
        var queue = new Queue<Guid>();
        var visited = new HashSet<Guid> { nodeId };
        EnqueueParents(nodeId, queue, visited);

        while (queue.Count > 0)
        {
            var candidate = queue.Dequeue();
            if (failingNodeIds.Contains(candidate))
            {
                return candidate;
            }

            EnqueueParents(candidate, queue, visited);
        }

        return null;
    }

    private void EnqueueParents(Guid nodeId, Queue<Guid> queue, HashSet<Guid> visited)
    {
        if (!_parentsByChild.TryGetValue(nodeId, out var parents))
        {
            return;
        }

        foreach (var parent in parents)
        {
            if (visited.Add(parent))
            {
                queue.Enqueue(parent);
            }
        }
    }
}
