using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Authentication tokens, authenticator keys and two-factor recovery codes.
/// </summary>
public class TokenTests
{
  private IdentityTestHost<IdentityUser, IdentityRole> _host = null!;
  private string _id = null!;

  [SetUp]
  public async Task SetUp()
  {
    _host = TestHost.Create();
    _id = await _host.CreateUserAsync("egor");
  }

  [TearDown]
  public async Task TearDown()
  {
    await _host.DisposeAsync();
  }

  private Task<string?> GetTokenAsync(string provider, string name)
  {
    return _host.RunAsync(async users =>
      await users.GetAuthenticationTokenAsync((await users.FindByIdAsync(_id))!, provider, name));
  }

  private Task SetTokenAsync(string provider, string name, string value)
  {
    return _host.RunAsync(async users =>
      (await users.SetAuthenticationTokenAsync((await users.FindByIdAsync(_id))!, provider, name, value))
      .AssertSucceeded());
  }

  [Test]
  public async Task AuthenticationToken_IsAddedUpdatedAndRemoved()
  {
    await SetTokenAsync("Google", "access_token", "v1");
    string? added = await GetTokenAsync("Google", "access_token");

    await SetTokenAsync("Google", "access_token", "v2");
    string? updated = await GetTokenAsync("Google", "access_token");

    await _host.RunAsync(async users =>
      (await users.RemoveAuthenticationTokenAsync((await users.FindByIdAsync(_id))!, "Google", "access_token"))
      .AssertSucceeded());
    string? removed = await GetTokenAsync("Google", "access_token");

    using (Assert.EnterMultipleScope())
    {
      Assert.That(added, Is.EqualTo("v1"));
      Assert.That(updated, Is.EqualTo("v2"));
      Assert.That(removed, Is.Null);
    }
  }

  [Test]
  public async Task Tokens_OfDifferentProviders_AreKeptApart()
  {
    await SetTokenAsync("Google", "access_token", "g");
    await SetTokenAsync("GitHub", "access_token", "h");
    await SetTokenAsync("Google", "access_token", "g2");

    using (Assert.EnterMultipleScope())
    {
      Assert.That(await GetTokenAsync("Google", "access_token"), Is.EqualTo("g2"));
      Assert.That(await GetTokenAsync("GitHub", "access_token"), Is.EqualTo("h"));
    }
  }

  [Test]
  public async Task AuthenticatorKey_IsReplacedOnReset()
  {
    async Task<string?> ResetAsync() => await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(_id))!;
      (await users.ResetAuthenticatorKeyAsync(user)).AssertSucceeded();
      return await users.GetAuthenticatorKeyAsync(user);
    });

    string? first = await ResetAsync();
    string? second = await ResetAsync();
    string? stored = await _host.RunAsync(async users => await users.GetAuthenticatorKeyAsync((await users.FindByIdAsync(_id))!));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(first, Is.Not.Null.And.Not.Empty);
      Assert.That(second, Is.Not.EqualTo(first));
      Assert.That(stored, Is.EqualTo(second), "the key shown after a reset must be the stored one");
    }
  }

  [Test]
  public async Task RecoveryCode_CanBeRedeemedOnlyOnce()
  {
    List<string> codes = await _host.RunAsync(async users =>
      (await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByIdAsync(_id))!, 5))!.ToList());

    IdentityResult first = await _host.RunAsync(async users =>
      await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(_id))!, codes[0]));
    IdentityResult second = await _host.RunAsync(async users =>
      await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(_id))!, codes[0]));
    int left = await _host.RunAsync(async users =>
      await users.CountRecoveryCodesAsync((await users.FindByIdAsync(_id))!));

    using (Assert.EnterMultipleScope())
    {
      first.AssertSucceeded();
      Assert.That(second.Succeeded, Is.False, "a redeemed recovery code must not work again");
      Assert.That(left, Is.EqualTo(4));
    }
  }

  [Test]
  public async Task RegeneratedRecoveryCodes_InvalidateOldOnes()
  {
    List<string> old = await _host.RunAsync(async users =>
      (await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByIdAsync(_id))!, 3))!.ToList());
    List<string> fresh = await _host.RunAsync(async users =>
      (await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByIdAsync(_id))!, 3))!.ToList());

    IdentityResult oldResult = await _host.RunAsync(async users =>
      await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(_id))!, old[0]));
    IdentityResult freshResult = await _host.RunAsync(async users =>
      await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(_id))!, fresh[0]));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(oldResult.Succeeded, Is.False, "codes replaced by new ones must stop working");
      freshResult.AssertSucceeded();
    }
  }
}
