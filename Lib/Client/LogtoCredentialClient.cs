using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using AtomiCloud.Diene.AuthEngine.Config;
using AtomiCloud.Diene.AuthEngine.Tokens;
using AtomiCloud.Diene.Problems;
using AtomiCloud.Diene.Results;

namespace AtomiCloud.Diene.AuthEngine.Client;

/// <summary>
/// Logto-backed credential acquisition over the OAuth 2.0 token endpoint and the
/// Management API.
/// </summary>
/// <remarks>
/// Every transport failure is converted into a problem-typed result rather than an
/// exception, so a caller composing this into a Result pipeline never has to guard it
/// with a try/catch to stay total.
/// </remarks>
public sealed class LogtoCredentialClient : ICredentialClient
{
    private readonly HttpClient _http;
    private readonly AuthEngineConfig _config;
    private readonly IAuthClock _clock;

    /// <summary>Creates a client over an injected <see cref="HttpClient" />.</summary>
    public LogtoCredentialClient(HttpClient http, AuthEngineConfig config, IAuthClock clock)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(clock);

        this._http = http;
        this._config = config;
        this._clock = clock;
    }

    /// <inheritdoc />
    public async Task<Result<TokenResponse, IDomainProblem>> AcquireAsync(
        string resource,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(resource))
        {
            return Result.Err<TokenResponse, IDomainProblem>(AuthProblems.AudienceMismatch());
        }

        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = this._config.Logto.AppId,
            ["client_secret"] = this._config.Logto.AppSecret,
            ["resource"] = resource,
        };

        if (scopes is { Count: > 0 }) form["scope"] = string.Join(' ', scopes);

        var payload = await this.PostFormAsync(this.TokenEndpoint(), form, cancellationToken)
            .ConfigureAwait(false);

        if (payload.IsFailure(out var failure)) return Result.Err<TokenResponse, IDomainProblem>(failure);

        return this.ToTokenResponse(payload.Get());
    }

    /// <inheritdoc />
    public async Task<Result<RefreshedTokens, IDomainProblem>> RefreshAsync(
        string refreshToken,
        string resource,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return Result.Err<RefreshedTokens, IDomainProblem>(AuthProblems.MalformedToken());
        }

        if (string.IsNullOrWhiteSpace(resource))
        {
            return Result.Err<RefreshedTokens, IDomainProblem>(AuthProblems.AudienceMismatch());
        }

        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = this._config.Logto.AppId,
            ["client_secret"] = this._config.Logto.AppSecret,
            ["refresh_token"] = refreshToken,
            ["resource"] = resource,
        };

        var payload = await this.PostFormAsync(this.TokenEndpoint(), form, cancellationToken)
            .ConfigureAwait(false);

        if (payload.IsFailure(out var failure)) return Result.Err<RefreshedTokens, IDomainProblem>(failure);

        var body = payload.Get();
        var access = this.ToTokenResponse(body);
        if (access.IsFailure(out var accessFailure))
        {
            return Result.Err<RefreshedTokens, IDomainProblem>(accessFailure);
        }

        // With rotation on, the response carries a replacement. When the IdP declines to
        // rotate, the presented token remains current — falling back to it keeps the
        // caller's stored credential correct instead of blanking it.
        var rotated = string.IsNullOrWhiteSpace(body.RefreshToken) ? refreshToken : body.RefreshToken;

        return Result.Ok<RefreshedTokens, IDomainProblem>(new RefreshedTokens(access.Get(), rotated));
    }

    /// <inheritdoc />
    public async Task<Result<Unit, IDomainProblem>> RevokeUserSessionsAsync(
        string userId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return Result.Err<Unit, IDomainProblem>(AuthProblems.MalformedToken());
        }

        var management = this._config.Logto.Management;
        var form = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = management.ClientId,
            ["client_secret"] = management.ClientSecret,
            ["resource"] = management.Resource,
            ["scope"] = "all",
        };

        var token = await this.PostFormAsync(this.TokenEndpoint(), form, cancellationToken)
            .ConfigureAwait(false);

        if (token.IsFailure(out var tokenFailure)) return Result.Err<Unit, IDomainProblem>(tokenFailure);

        var accessToken = token.Get().AccessToken;
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            return Result.Err<Unit, IDomainProblem>(AuthProblems.MalformedToken());
        }

        var user = new Uri(management.Endpoint, $"api/users/{Uri.EscapeDataString(userId)}/");

        try
        {
            // A session takes its own grants along, also those of Logto's built-in apps, which the
            // list of grants leaves out. A grant can outlive its session, so the rest follows after,
            // when no session is left that could give a new one.
            var sessions = await this
                .RevokeEachAsync(
                    new Uri(user, "sessions"),
                    accessToken,
                    found => found.Sessions?.Select(session => session.Payload.Uid),
                    "?revokeGrantsTarget=all",
                    cancellationToken)
                .ConfigureAwait(false);
            var grants = await this
                .RevokeEachAsync(
                    new Uri(user, "grants"),
                    accessToken,
                    found => found.Grants?.Select(grant => grant.Id),
                    string.Empty,
                    cancellationToken)
                .ConfigureAwait(false);
            return sessions.IsFailure() ? sessions : grants;
        }
        catch (HttpRequestException)
        {
            return Result.Err<Unit, IDomainProblem>(AuthProblems.IdentityProviderUnreachable());
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Result.Err<Unit, IDomainProblem>(AuthProblems.IdentityProviderUnreachable());
        }
    }

    /// <summary>
    /// Logto has no route that ends all of them at once, only a list and one delete for each.
    /// One that is gone by the time of its delete is what the caller asked for, not a failure.
    /// One that cannot be ended does not keep the others alive: the rest is tried, then the first
    /// failure is returned.
    /// </summary>
    private async Task<Result<Unit, IDomainProblem>> RevokeEachAsync(
        Uri list,
        string accessToken,
        Func<UserAuthorizations, IEnumerable<string>?> ids,
        string query,
        CancellationToken cancellationToken)
    {
        using var listed = await this
            .SendAsync(HttpMethod.Get, list, accessToken, cancellationToken)
            .ConfigureAwait(false);
        if (!listed.IsSuccessStatusCode) return Result.Err<Unit, IDomainProblem>(FromStatus(listed.StatusCode));

        IEnumerable<string>? all;
        try
        {
            var found = await listed.Content
                .ReadFromJsonAsync<UserAuthorizations>(cancellationToken)
                .ConfigureAwait(false);
            all = found is null ? null : ids(found);
        }
        catch (System.Text.Json.JsonException)
        {
            all = null;
        }

        if (all is null) return Result.Err<Unit, IDomainProblem>(AuthProblems.MalformedToken());

        IDomainProblem? first = null;
        foreach (var id in all)
        {
            using var revoked = await this
                .SendAsync(
                    HttpMethod.Delete,
                    new Uri($"{list.AbsoluteUri}/{Uri.EscapeDataString(id)}{query}"),
                    accessToken,
                    cancellationToken)
                .ConfigureAwait(false);
            if (!revoked.IsSuccessStatusCode && revoked.StatusCode != System.Net.HttpStatusCode.NotFound)
                first ??= FromStatus(revoked.StatusCode);
        }

        return first is null
            ? Result.Ok<Unit, IDomainProblem>(new Unit())
            : Result.Err<Unit, IDomainProblem>(first);
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        Uri uri,
        string accessToken,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, uri);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        return await this._http.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private Uri TokenEndpoint() => new(this._config.Logto.Endpoint, "oidc/token");

    private async Task<Result<LogtoTokenPayload, IDomainProblem>> PostFormAsync(
        Uri endpoint,
        Dictionary<string, string> form,
        CancellationToken cancellationToken)
    {
        try
        {
            using var content = new FormUrlEncodedContent(form);
            using var response = await this._http
                .PostAsync(endpoint, content, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return Result.Err<LogtoTokenPayload, IDomainProblem>(FromStatus(response.StatusCode));
            }

            var payload = await response.Content
                .ReadFromJsonAsync<LogtoTokenPayload>(cancellationToken)
                .ConfigureAwait(false);

            return payload is null
                ? Result.Err<LogtoTokenPayload, IDomainProblem>(AuthProblems.MalformedToken())
                : Result.Ok<LogtoTokenPayload, IDomainProblem>(payload);
        }
        catch (HttpRequestException)
        {
            return Result.Err<LogtoTokenPayload, IDomainProblem>(AuthProblems.IdentityProviderUnreachable());
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Result.Err<LogtoTokenPayload, IDomainProblem>(AuthProblems.IdentityProviderUnreachable());
        }
        catch (System.Text.Json.JsonException)
        {
            return Result.Err<LogtoTokenPayload, IDomainProblem>(AuthProblems.MalformedToken());
        }
    }

    private Result<TokenResponse, IDomainProblem> ToTokenResponse(LogtoTokenPayload payload)
    {
        if (string.IsNullOrWhiteSpace(payload.AccessToken))
        {
            return Result.Err<TokenResponse, IDomainProblem>(AuthProblems.MalformedToken());
        }

        // A missing or non-positive expires_in falls back to the configured access
        // lifetime rather than being treated as "already expired", which would make the
        // cache re-acquire on every single call.
        var seconds = payload.ExpiresIn > 0
            ? TimeSpan.FromSeconds(payload.ExpiresIn)
            : this._config.Lifetimes.Access;

        return Result.Ok<TokenResponse, IDomainProblem>(
            new TokenResponse(payload.AccessToken, this._clock.UtcNow + seconds));
    }

    private static IDomainProblem FromStatus(System.Net.HttpStatusCode status) => status switch
    {
        System.Net.HttpStatusCode.Unauthorized => AuthProblems.InvalidClientCredentials(),
        System.Net.HttpStatusCode.Forbidden => AuthProblems.MissingScopes([], []),
        _ => AuthProblems.IdentityProviderRejected(
            ((int)status).ToString(CultureInfo.InvariantCulture)),
    };

    private sealed record LogtoTokenPayload
    {
        [JsonPropertyName("access_token")]
        public string? AccessToken { get; init; }

        [JsonPropertyName("refresh_token")]
        public string? RefreshToken { get; init; }

        [JsonPropertyName("expires_in")]
        public int ExpiresIn { get; init; }

        [JsonPropertyName("token_type")]
        public string? TokenType { get; init; }
    }

    // The answers of the two lists. Each has only its own property.
    private sealed record UserAuthorizations(
        [property: JsonPropertyName("grants")] IReadOnlyList<UserGrant>? Grants,
        [property: JsonPropertyName("sessions")] IReadOnlyList<UserSession>? Sessions);

    // ReSharper disable once ClassNeverInstantiated.Local
    private sealed record UserGrant(
        [property: JsonPropertyName("id")] [property: JsonRequired] string Id);

    // ReSharper disable once ClassNeverInstantiated.Local
    private sealed record UserSession(
        [property: JsonPropertyName("payload")] [property: JsonRequired] UserSessionPayload Payload);

    // ReSharper disable once ClassNeverInstantiated.Local
    private sealed record UserSessionPayload(
        [property: JsonPropertyName("uid")] [property: JsonRequired] string Uid);
}
