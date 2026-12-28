using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using AtomiCloud.Diene.AuthEngine;
using AtomiCloud.Diene.AuthEngine.Client;
using AtomiCloud.Diene.AuthEngine.Module;
using AtomiCloud.Diene.AuthEngine.TestHelper.Fakes;
using AtomiCloud.Diene.AuthEngine.Tokens;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AtomiCloud.DotnetBase.IntTest.Logto;

/// <summary>
/// The engine as a service composes it, against a real Logto and a person who really signed in.
/// </summary>
public sealed class AuthEngine_AgainstLogto(LogtoServer logto) : IClassFixture<LogtoServer>
{
    [Fact]
    public async Task Session_accepts_a_token_for_this_service_and_refuses_one_for_another()
    {
        await using var service = await this.StartAsync();
        var (subject, refreshToken) = await logto.SignInAsync("session_person");
        var (own, rotated) = await this.TokenAsync(refreshToken, LogtoServer.Audience);
        var (other, _) = await this.TokenAsync(rotated, LogtoServer.OtherAudience);

        using var accepted = await SendAsync(service, HttpMethod.Get, "/app-handoff/session", own);
        using var refused = await SendAsync(service, HttpMethod.Get, "/app-handoff/session", other);

        accepted.StatusCode.Should().Be(HttpStatusCode.OK);
        var session = await accepted.Content.ReadFromJsonAsync<JsonNode>(TestContext.Current.CancellationToken);
        session!["subject"]!.GetValue<string>().Should().Be(subject);
        refused.IsSuccessStatusCode.Should().BeFalse();
    }

    [Fact]
    public async Task Mint_accepts_a_token_for_this_service_and_the_nonce_can_be_redeemed()
    {
        await using var service = await this.StartAsync();
        var (_, refreshToken) = await logto.SignInAsync("handoff_person");
        var (own, _) = await this.TokenAsync(refreshToken, LogtoServer.Audience);

        using var minted = await SendAsync(service, HttpMethod.Post, "/app-handoff", own);

        minted.StatusCode.Should().Be(HttpStatusCode.OK);
        var handoff = await minted.Content.ReadFromJsonAsync<JsonNode>(TestContext.Current.CancellationToken);
        var redeemed = await service.Services.GetRequiredService<IDeferredTokenMinter>()
            .Exchange(handoff!["nonce"]!.GetValue<string>(), TestContext.Current.CancellationToken);
        redeemed.IsSuccess().Should().BeTrue();
    }

    [Fact]
    public async Task Revoke_ends_every_session_and_no_refresh_token_works_afterwards()
    {
        await using var service = await this.StartAsync();
        var (subject, refreshToken) = await logto.SignInAsync("revoked_person");
        var (bystander, untouched) = await logto.SignInAsync("other_person");
        var (_, rotated) = await this.TokenAsync(refreshToken, LogtoServer.Audience);
        (await logto.CountAsync(subject, "sessions")).Should().Be(1);

        var outcome = await service.Services.GetRequiredService<ICredentialClient>()
            .RevokeUserSessionsAsync(subject, TestContext.Current.CancellationToken);

        outcome.IsSuccess().Should().BeTrue();
        (await logto.CountAsync(subject, "sessions")).Should().Be(0);
        (await logto.CountAsync(subject, "grants")).Should().Be(0);
        var (status, body) = await logto.RefreshAsync(rotated, LogtoServer.Audience);
        status.Should().Be(HttpStatusCode.BadRequest);
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");

        // Only this person: somebody else stays signed in.
        (await logto.CountAsync(bystander, "sessions")).Should().Be(1);
        await this.TokenAsync(untouched, LogtoServer.Audience);
    }

    [Fact]
    public async Task Revoke_reaches_a_refresh_token_whose_session_is_already_gone_and_may_be_repeated()
    {
        await using var service = await this.StartAsync();
        var (subject, refreshToken) = await logto.SignInAsync("late_person");
        await logto.EndSessionsAsync(subject);
        var (_, rotated) = await this.TokenAsync(refreshToken, LogtoServer.Audience);
        var client = service.Services.GetRequiredService<ICredentialClient>();

        var first = await client.RevokeUserSessionsAsync(subject, TestContext.Current.CancellationToken);
        var second = await client.RevokeUserSessionsAsync(subject, TestContext.Current.CancellationToken);

        first.IsSuccess().Should().BeTrue();
        second.IsSuccess().Should().BeTrue();
        (await logto.RefreshAsync(rotated, LogtoServer.Audience)).Status.Should().Be(HttpStatusCode.BadRequest);
    }

    private static async Task<HttpResponseMessage> SendAsync(WebApplication service, HttpMethod method, string path, string token)
    {
        var address = service.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(method, $"{address}{path}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (method == HttpMethod.Post) request.Content = JsonContent.Create(new { });
        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private async Task<(string AccessToken, string RefreshToken)> TokenAsync(string refreshToken, string audience)
    {
        var (status, body) = await logto.RefreshAsync(refreshToken, audience);
        status.Should().Be(HttpStatusCode.OK, body.ToJsonString());
        return (body["access_token"]!.GetValue<string>(), body["refresh_token"]!.GetValue<string>());
    }

    private async Task<WebApplication> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddAtomiAuthEngine(logto.Config);
        builder.Services.AddSingleton<IDeferredTokenStore>(new InMemoryDeferredTokenStore(SystemAuthClock.Instance));
        var service = builder.Build();
        service.MapAtomiAuthEngine(logto.Config);
        await service.StartAsync(TestContext.Current.CancellationToken);
        return service;
    }
}
