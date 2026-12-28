using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using AtomiCloud.Diene.AuthEngine.Config;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Networks;
using Microsoft.AspNetCore.WebUtilities;

namespace AtomiCloud.DotnetBase.IntTest.Logto;

/// <summary>
/// A throwaway Logto with everything the engine needs: an API resource, a machine app for the
/// management API, an app and people who can sign in to it. A fake cannot show that a route or a
/// claim is the one that Logto really has.
/// </summary>
// ReSharper disable once ClassNeverInstantiated.Global
public sealed class LogtoServer : IAsyncLifetime
{
    /// <summary>The resource indicator of the service under test.</summary>
    internal const string Audience = "https://api.auth-engine.test";

    /// <summary>A second resource, whose tokens the service must refuse.</summary>
    internal const string OtherAudience = "https://other.auth-engine.test";

    private const string ManagementResource = "https://default.logto.app/api";
    private const string Callback = "http://localhost:9/callback";
    private const string Password = "throwaway-Password-1";

    // The example pair of RFC 7636: an app without a secret has to send it.
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    // A container that does not come up says so, instead of holding the job until its own limit.
    private static readonly TimeSpan StartLimit = TimeSpan.FromMinutes(3);

    // The issuer in a token is Logto's own address, so the port must be known before it starts and
    // be the same one inside the container and outside.
    private readonly int _port = FreePort();
    private readonly int _adminPort = FreePort();
    private readonly INetwork _network = new NetworkBuilder().Build();
    private readonly IContainer _postgres;
    private readonly IContainer _logto;
    private readonly HttpClient _anonymous = new();
    private readonly HttpClient _management = new();
    private string _app = string.Empty;

    /// <summary>Describes the two containers. Nothing starts before <see cref="InitializeAsync" />.</summary>
    public LogtoServer()
    {
        this._postgres = new ContainerBuilder("postgres:17-alpine")
            .WithNetwork(this._network)
            .WithNetworkAliases("postgres")
            .WithEnvironment("POSTGRES_PASSWORD", "throwaway")
            .WithWaitStrategy(Wait.ForUnixContainer()
                .UntilCommandIsCompleted(["pg_isready", "-h", "127.0.0.1"], wait => wait.WithTimeout(StartLimit)))
            .Build();
        this._logto = new ContainerBuilder("ghcr.io/logto-io/logto:1.47.0")
            .WithNetwork(this._network)
            .WithPortBinding(this._port, this._port)
            .WithPortBinding(this._adminPort, this._adminPort)
            .WithEnvironment("DB_URL", "postgres://postgres:throwaway@postgres:5432/logto")
            .WithEnvironment("PORT", $"{this._port}")
            .WithEnvironment("ADMIN_PORT", $"{this._adminPort}")
            .WithEnvironment("ENDPOINT", this.Endpoint)
            .WithEnvironment("ADMIN_ENDPOINT", $"http://localhost:{this._adminPort}")
            .WithEntrypoint("sh", "-c", "npm run cli db seed -- --swe && exec npm start")
            .WithWaitStrategy(Wait.ForUnixContainer()
                .UntilHttpRequestIsSucceeded(
                    request => request
                        .ForPort((ushort)this._port)
                        .ForPath("/oidc/.well-known/openid-configuration"),
                    wait => wait.WithTimeout(StartLimit)))
            .Build();
    }

    private string Endpoint => $"http://localhost:{this._port}";

    /// <summary>Gets what a service would configure for this Logto.</summary>
    internal AuthEngineConfig Config { get; private set; } = null!;

    /// <inheritdoc />
    public async ValueTask InitializeAsync()
    {
        await this._postgres.StartAsync();
        await this._logto.StartAsync();

        // Every self-hosted Logto is born with this app. Its secret stands only in the database.
        var born = await this._postgres.ExecAsync([
            "psql", "-U", "postgres", "-d", "logto", "-At", "-c",
            "select secret from applications where tenant_id = 'admin' and id = 'm-default'",
        ]);
        var token = await this.TokenAsync($"http://localhost:{this._adminPort}", new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "m-default",
            ["client_secret"] = born.Stdout.Trim(),
            ["resource"] = ManagementResource,
            ["scope"] = "all",
        });
        this._management.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", Text(token, "access_token"));

        await this.CreateAsync("resources", new { name = "service", indicator = Audience });
        await this.CreateAsync("resources", new { name = "other", indicator = OtherAudience });
        this._app = Text(
            await this.CreateAsync("applications", new
            {
                name = "app",
                type = "Native",
                oidcClientMetadata = new { redirectUris = new[] { Callback }, postLogoutRedirectUris = Array.Empty<string>() },
            }),
            "id");

        // The web session that mints a handoff carries the address of the person as a claim.
        using var claims = await this._management.PutAsJsonAsync(
            $"{this.Endpoint}/api/configs/jwt-customizer/access-token",
            new { script = "const getCustomJwtClaims = async ({ context }) => ({ email: context.user.primaryEmail });" });
        claims.EnsureSuccessStatusCode();

        this.Config = await this.ConfigureAsync();
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        this._anonymous.Dispose();
        this._management.Dispose();
        await this._logto.DisposeAsync();
        await this._postgres.DisposeAsync();
        await this._network.DisposeAsync();
    }

    /// <summary>Creates a person and signs in as that person, step by step as a browser would.</summary>
    internal async Task<(string Subject, string RefreshToken)> SignInAsync(string name)
    {
        var subject = Text(
            await this.CreateAsync("users", new { username = name, password = Password, primaryEmail = $"{name}@example.test" }),
            "id");

        using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        KeyValuePair<string, string?>[] query =
        [
            new("client_id", this._app),
            new("redirect_uri", Callback),
            new("response_type", "code"),
            new("scope", "openid offline_access"),
            new("prompt", "consent"),
            new("code_challenge", Challenge),
            new("code_challenge_method", "S256"),
            new("resource", Audience),
            new("resource", OtherAudience),
        ];
        await VisitAsync(browser, QueryHelpers.AddQueryString($"{this.Endpoint}/oidc/auth", query));

        using var begin = await browser.PutAsJsonAsync($"{this.Endpoint}/api/experience", new { interactionEvent = "SignIn" });
        begin.EnsureSuccessStatusCode();
        var verified = await this.PostAsync(browser, "experience/verification/password", new
        {
            identifier = new { type = "username", value = name },
            password = Password,
        });
        await this.PostAsync(browser, "experience/identification", new { verificationId = Text(verified, "verificationId") });
        var submitted = await this.PostAsync(browser, "experience/submit", new { });
        // Logto gives the consent for its own apps by itself, so this ends at the callback.
        var landed = await VisitAsync(browser, Text(submitted, "redirectTo"));
        var token = await this.TokenAsync(this.Endpoint, new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = this._app,
            ["redirect_uri"] = Callback,
            ["code_verifier"] = Verifier,
            ["code"] = QueryHelpers.ParseQuery(landed.Query)["code"].ToString(),
        });
        return (subject, Text(token, "refresh_token"));
    }

    /// <summary>Asks for a new access token, the way the app does while its person works on.</summary>
    internal async Task<(HttpStatusCode Status, JsonNode Body)> RefreshAsync(string refreshToken, string audience)
    {
        using var response = await this._anonymous.PostAsync($"{this.Endpoint}/oidc/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = this._app,
                ["refresh_token"] = refreshToken,
                ["resource"] = audience,
            }));
        return (response.StatusCode, (await response.Content.ReadFromJsonAsync<JsonNode>())!);
    }

    /// <summary>Counts what Logto still holds for a person.</summary>
    internal async Task<int> CountAsync(string subject, string kind) => (await this.ListAsync(subject, kind)).Count;

    /// <summary>Ends the sessions of a person and leaves their refresh tokens alone, as time does.</summary>
    internal async Task EndSessionsAsync(string subject)
    {
        foreach (var session in await this.ListAsync(subject, "sessions"))
        {
            using var response = await this._management.DeleteAsync(
                $"{this.Endpoint}/api/users/{subject}/sessions/{Text(session!["payload"]!, "uid")}");
            await ReadAsync(response);
        }
    }

    private async Task<JsonArray> ListAsync(string subject, string kind)
    {
        var found = await this._management.GetFromJsonAsync<JsonNode>($"{this.Endpoint}/api/users/{subject}/{kind}");
        return found![kind]!.AsArray();
    }

    private async Task<AuthEngineConfig> ConfigureAsync()
    {
        var app = await this.CreateAsync("applications", new
        {
            name = "manager",
            type = "MachineToMachine",
            oidcClientMetadata = new { redirectUris = Array.Empty<string>(), postLogoutRedirectUris = Array.Empty<string>() },
        });
        var id = Text(app, "id");
        var roles = await this._management.GetFromJsonAsync<JsonNode>($"{this.Endpoint}/api/roles");
        var role = roles!.AsArray().Single(role => Text(role!, "name") == "Logto Management API access")!;
        await this.PostAsync(this._management, $"applications/{id}/roles", new { roleIds = new[] { Text(role, "id") } });
        var secrets = await this._management.GetFromJsonAsync<JsonNode>($"{this.Endpoint}/api/applications/{id}/secrets");

        var management = LogtoManagementConfig.Create(this.Endpoint, ManagementResource, id, Text(secrets![0]!, "value")).Get();
        var logto = LogtoConfig.Create(this.Endpoint, $"{this.Endpoint}/oidc", this._app, "unused", management).Get();
        return AuthEngineConfig.Create(
            logto,
            HandoffConfig.Default,
            TokenLifetimeConfig.Default,
            "home_landscape",
            Audience).Get();
    }

    private Task<JsonNode> CreateAsync(string kind, object value) => this.PostAsync(this._management, kind, value);

    private async Task<JsonNode> PostAsync(HttpClient http, string path, object value)
    {
        using var response = await http.PostAsJsonAsync($"{this.Endpoint}/api/{path}", value);
        return await ReadAsync(response);
    }

    private async Task<JsonNode> TokenAsync(string server, Dictionary<string, string> form)
    {
        using var response = await this._anonymous.PostAsync($"{server}/oidc/token", new FormUrlEncodedContent(form));
        return await ReadAsync(response);
    }

    /// <summary>Reads an answer. A refusal names its reason, or a failed set-up would say only "400".</summary>
    private static async Task<JsonNode> ReadAsync(HttpResponseMessage response)
    {
        var answer = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException(
                $"Logto answered {(int)response.StatusCode} to {response.RequestMessage?.RequestUri}: {answer}");
        return JsonNode.Parse(answer.Length == 0 ? "{}" : answer)!;
    }

    /// <summary>Follows redirects to a page, or to the callback: nothing listens there, its address is the answer.</summary>
    private static async Task<Uri> VisitAsync(HttpClient browser, string address)
    {
        var next = new Uri(address);
        while (!next.AbsoluteUri.StartsWith(Callback, StringComparison.Ordinal))
        {
            using var response = await browser.GetAsync(next);
            if (response.Headers.Location is null)
            {
                response.EnsureSuccessStatusCode();
                break;
            }

            next = new Uri(next, response.Headers.Location);
        }

        return next;
    }

    private static string Text(JsonNode node, string name) => node[name]!.GetValue<string>();

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
