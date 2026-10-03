#if NET10_0_OR_GREATER
using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Passkeys (WebAuthn credentials) stored with the user.
/// </summary>
public class PasskeyTests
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

  private static UserPasskeyInfo Passkey(byte id, uint signCount = 0, string? name = null)
  {
    return new UserPasskeyInfo([id, 1, 2, 3], [9, 9, 9], new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero), signCount, ["usb"],
      isUserVerified: true, isBackupEligible: false, isBackedUp: false, [7], [8])
    {
      Name = name
    };
  }

  private Task AddOrUpdateAsync(UserPasskeyInfo passkey)
  {
    return _host.RunAsync(async users =>
      (await users.AddOrUpdatePasskeyAsync((await users.FindByIdAsync(_id))!, passkey)).AssertSucceeded());
  }

  [Test]
  public async Task Passkeys_AreAddedAndListed()
  {
    await AddOrUpdateAsync(Passkey(1, name: "laptop"));
    await AddOrUpdateAsync(Passkey(2, name: "phone"));

    IList<UserPasskeyInfo> passkeys = await _host.RunAsync(async users => await users.GetPasskeysAsync((await users.FindByIdAsync(_id))!));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(passkeys.Select(p => p.Name), Is.EquivalentTo(new[] { "laptop", "phone" }));
      Assert.That(passkeys.Single(p => p.Name == "laptop").PublicKey, Is.EqualTo(new byte[] { 9, 9, 9 }));
    }
  }

  [Test]
  public async Task Passkey_IsUpdatedInPlace()
  {
    await AddOrUpdateAsync(Passkey(1, signCount: 1, name: "laptop"));
    await AddOrUpdateAsync(Passkey(2, signCount: 1, name: "phone"));

    await AddOrUpdateAsync(Passkey(1, signCount: 5, name: "work laptop"));

    UserPasskeyInfo? updated = await _host.RunAsync(async users => await users.GetPasskeyAsync((await users.FindByIdAsync(_id))!, [1, 1, 2, 3]));
    UserPasskeyInfo? untouched = await _host.RunAsync(async users => await users.GetPasskeyAsync((await users.FindByIdAsync(_id))!, [2, 1, 2, 3]));
    int count = await _host.RunAsync(async users => (await users.GetPasskeysAsync((await users.FindByIdAsync(_id))!)).Count);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(updated?.SignCount, Is.EqualTo(5u));
      Assert.That(updated?.Name, Is.EqualTo("work laptop"));
      Assert.That(untouched?.SignCount, Is.EqualTo(1u));
      Assert.That(count, Is.EqualTo(2));
    }
  }

  [Test]
  public async Task UserIsFoundByPasskey()
  {
    await AddOrUpdateAsync(Passkey(1));

    IdentityUser? found = await _host.RunAsync(users => users.FindByPasskeyIdAsync([1, 1, 2, 3]));
    IdentityUser? missing = await _host.RunAsync(users => users.FindByPasskeyIdAsync([5, 5]));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(found?.Id, Is.EqualTo(_id));
      Assert.That(missing, Is.Null);
    }
  }

  [Test]
  public async Task Passkey_IsRemoved()
  {
    await AddOrUpdateAsync(Passkey(1));
    await AddOrUpdateAsync(Passkey(2));

    await _host.RunAsync(async users =>
      (await users.RemovePasskeyAsync((await users.FindByIdAsync(_id))!, [1, 1, 2, 3])).AssertSucceeded());

    IList<UserPasskeyInfo> passkeys = await _host.RunAsync(async users => await users.GetPasskeysAsync((await users.FindByIdAsync(_id))!));

    Assert.That(passkeys.Select(p => p.CredentialId[0]), Is.EqualTo(new byte[] { 2 }));
  }
}
#endif
