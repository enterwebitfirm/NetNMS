namespace NetNMS.Security;

public enum NetNmsRole
{
    Viewer,
    Operator,
    Auditor,
    Admin,
    BreakGlass,
}

public enum RbacAction
{
    TelemetryRead,
    IncidentAckOrTriage,
    InventoryManage,
    AlertRulesManage,
    SecretsManage,
    UsersManage,
    AuditReadVerify,
    SnmpLegacyWaiverIssue,
    SystemBackupOrCaRotate,
}

public sealed record AuthContext(
    string UserId,
    IReadOnlySet<NetNmsRole> Roles,
    DateTimeOffset? LastMfaUtc);

/// <summary>
/// Default-deny RBAC matrix with step-up MFA enforcement for sensitive operations.
/// </summary>
public static class RbacPolicy
{
    public static readonly TimeSpan StepUpMfaWindow = TimeSpan.FromMinutes(5);

    private static readonly Dictionary<RbacAction, NetNmsRole[]> AllowedRoles = new()
    {
        [RbacAction.TelemetryRead] = [NetNmsRole.Viewer, NetNmsRole.Operator, NetNmsRole.Auditor, NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.IncidentAckOrTriage] = [NetNmsRole.Operator, NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.InventoryManage] = [NetNmsRole.Operator, NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.AlertRulesManage] = [NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.SecretsManage] = [NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.UsersManage] = [NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.AuditReadVerify] = [NetNmsRole.Auditor, NetNmsRole.Admin, NetNmsRole.BreakGlass],
        [RbacAction.SnmpLegacyWaiverIssue] = [NetNmsRole.BreakGlass],
        [RbacAction.SystemBackupOrCaRotate] = [NetNmsRole.Admin, NetNmsRole.BreakGlass],
    };

    private static readonly HashSet<RbacAction> StepUpRequired =
    [
        RbacAction.SecretsManage,
        RbacAction.UsersManage,
        RbacAction.SnmpLegacyWaiverIssue,
        RbacAction.SystemBackupOrCaRotate,
    ];

    public static bool IsAuthorized(
        AuthContext? context,
        RbacAction permission,
        DateTimeOffset nowUtc)
    {
        if (context is null || context.Roles.Count == 0)
        {
            return false;
        }

        if (!AllowedRoles.TryGetValue(permission, out var allowed))
        {
            return false;
        }

        if (!context.Roles.Any(r => allowed.Contains(r)))
        {
            return false;
        }

        if (StepUpRequired.Contains(permission))
        {
            if (context.LastMfaUtc is null)
            {
                return false;
            }

            var age = nowUtc - context.LastMfaUtc.Value;
            if (age < TimeSpan.Zero || age > StepUpMfaWindow)
            {
                return false;
            }
        }

        return true;
    }
}
