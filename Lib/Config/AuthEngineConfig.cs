using AtomiCloud.Diene.Results;

namespace AtomiCloud.Diene.AuthEngine.Config;

/// <summary>
/// Validated auth-engine configuration. The OIDC issuer is baked in at build time
/// and is never sourced from a discovery document, so a compromised document cannot
/// redirect trust to another issuer.
/// </summary>
public sealed class AuthEngineConfig
{
    private AuthEngineConfig(
        LogtoConfig logto,
        HandoffConfig handoff,
        TokenLifetimeConfig lifetimes,
        string homeLandscapeClaim,
        string audience)
    {
        this.Logto = logto;
        this.Handoff = handoff;
        this.Lifetimes = lifetimes;
        this.HomeLandscapeClaim = homeLandscapeClaim;
        this.Audience = audience;
    }

    /// <summary>Gets the Logto identity-provider settings.</summary>
    public LogtoConfig Logto { get; }

    /// <summary>Gets the app-handoff controller-module settings.</summary>
    public HandoffConfig Handoff { get; }

    /// <summary>Gets the token lifetime settings.</summary>
    public TokenLifetimeConfig Lifetimes { get; }

    /// <summary>Gets the claim name carrying the user's home landscape.</summary>
    public string HomeLandscapeClaim { get; }

    /// <summary>
    /// Gets the audience that a token for the mounted endpoints must carry: the resource
    /// indicator of this service. It is the issuer when <see cref="Create(LogtoConfig?, HandoffConfig?, TokenLifetimeConfig?, string?)" />
    /// was called without one.
    /// </summary>
    public string Audience { get; }

    /// <summary>
    /// Validates every field and returns a typed failure rather than throwing, so a
    /// misconfigured service fails fast at composition with an actionable reason. The mounted
    /// endpoints then expect the issuer as audience; pass the service's own audience to the
    /// other overload.
    /// </summary>
    public static Result<AuthEngineConfig, ConfigError> Create(
        LogtoConfig? logto,
        HandoffConfig? handoff,
        TokenLifetimeConfig? lifetimes,
        string? homeLandscapeClaim) =>
        Create(logto, handoff, lifetimes, homeLandscapeClaim, logto?.Issuer);

    /// <summary>
    /// Validates every field, including the audience that the mounted endpoints expect: the
    /// resource indicator under which this service is registered in Logto.
    /// </summary>
    public static Result<AuthEngineConfig, ConfigError> Create(
        LogtoConfig? logto,
        HandoffConfig? handoff,
        TokenLifetimeConfig? lifetimes,
        string? homeLandscapeClaim,
        string? audience)
    {
        if (logto is null) return new ConfigError("logto", "Logto configuration is required.");
        if (handoff is null) return new ConfigError("handoff", "Handoff configuration is required.");
        if (lifetimes is null) return new ConfigError("lifetimes", "Token lifetime configuration is required.");
        if (string.IsNullOrWhiteSpace(homeLandscapeClaim))
        {
            return new ConfigError("homeLandscapeClaim", "Home landscape claim name must not be blank.");
        }

        if (string.IsNullOrWhiteSpace(audience)) return new ConfigError("audience", "Audience must not be blank.");

        return new AuthEngineConfig(logto, handoff, lifetimes, homeLandscapeClaim.Trim(), audience.Trim());
    }
}
