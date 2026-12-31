var command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";

switch (command)
{
    case "version":
        Console.WriteLine("netnms-cli 0.1.0 (Enterweb/NetNMS)");
        return 0;

    case "help":
    case "--help":
    case "-h":
        Console.WriteLine("Usage: netnms-cli <command>");
        Console.WriteLine("Commands:");
        Console.WriteLine("  version           Print CLI version");
        Console.WriteLine("  bootstrap-token   Display first-run setup token (Windows Service IPC, Phase 4)");
        Console.WriteLine("  audit-verify      Verify HMAC-chained audit log integrity (Phase 4)");
        Console.WriteLine("  help              Show this help message");
        return 0;

    default:
        Console.Error.WriteLine($"Unknown command: {command}. Run 'netnms-cli help'.");
        return 2;
}
