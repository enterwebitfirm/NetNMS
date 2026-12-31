using System.Security.Authentication;
using NetNMS.Api;

var builder = WebApplication.CreateBuilder(args);

if (OperatingSystem.IsWindows())
{
    builder.Host.UseWindowsService(options => options.ServiceName = "NetNMS");
}

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols = SslProtocols.Tls13;
    });
});

var app = builder.Build();

app.UseMiddleware<SecurityHeadersMiddleware>();
app.MapNetNmsEndpoints();

await app.RunAsync().ConfigureAwait(false);

public partial class Program;
