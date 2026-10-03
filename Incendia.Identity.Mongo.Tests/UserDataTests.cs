using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Passwords, security stamps, email, phone, lockout and two-factor flags, each checked in a new scope after saving.
/// </summary>
public class UserDataTests
{
  private IdentityTestHost<IdentityUser, IdentityRole> _host = null!;

  [SetUp]
  public void SetUp()
  {
    _host = TestHost.Create(configureIdentity: options =>
    {
      options.Lockout.MaxFailedAccessAttempts = 3;
      options.Lockout.AllowedForNewUsers = true;
    });
  }

  [TearDown]
  public async Task TearDown()
  {
    await _host.DisposeAsync();
  }

  [Test]
  public async Task Password_IsSetChangedAndRemoved()
  {
    string id = await _host.CreateUserAsync("egor", password: "first");

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      Assert.That(await users.CheckPasswordAsync(user, "first"), Is.True);
      (await users.ChangePasswordAsync(user, "first", "second")).AssertSucceeded();
    });

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      using (Assert.EnterMultipleScope())
      {
        Assert.That(await users.CheckPasswordAsync(user, "first"), Is.False);
        Assert.That(await users.CheckPasswordAsync(user, "second"), Is.True);
      }

      (await users.RemovePasswordAsync(user)).AssertSucceeded();
    });

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      Assert.That(await users.HasPasswordAsync(user), Is.False);
      (await users.AddPasswordAsync(user, "third")).AssertSucceeded();
    });

    bool valid = await _host.RunAsync(async users => await users.CheckPasswordAsync((await users.FindByIdAsync(id))!, "third"));
    Assert.That(valid, Is.True);
  }

  [Test]
  public async Task SecurityStamp_IsRotatedAndPersisted()
  {
    string id = await _host.CreateUserAsync("egor");
    string? before = (await _host.LoadUserAsync(id)).SecurityStamp;

    await _host.RunAsync(async users =>
      (await users.UpdateSecurityStampAsync((await users.FindByIdAsync(id))!)).AssertSucceeded());

    string? after = (await _host.LoadUserAsync(id)).SecurityStamp;

    using (Assert.EnterMultipleScope())
    {
      Assert.That(before, Is.Not.Null.And.Not.Empty);
      Assert.That(after, Is.Not.EqualTo(before));
    }
  }

  [Test]
  public async Task Email_IsChangedAndConfirmed()
  {
    string id = await _host.CreateUserAsync("egor", "old@example.com");

    await _host.RunAsync(async users =>
      (await users.SetEmailAsync((await users.FindByIdAsync(id))!, "new@example.com")).AssertSucceeded());

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByEmailAsync("NEW@example.com"))!;
      string token = await users.GenerateEmailConfirmationTokenAsync(user);
      (await users.ConfirmEmailAsync(user, token)).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored.Email, Is.EqualTo("new@example.com"));
      Assert.That(stored.NormalizedEmail, Is.EqualTo("NEW@EXAMPLE.COM"));
      Assert.That(stored.EmailConfirmed, Is.True);
    }
  }

  [Test]
  public async Task PhoneNumber_IsChangedWithToken()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      string token = await users.GenerateChangePhoneNumberTokenAsync(user, "+70000000000");
      (await users.ChangePhoneNumberAsync(user, "+70000000000", token)).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored.PhoneNumber, Is.EqualTo("+70000000000"));
      Assert.That(stored.PhoneNumberConfirmed, Is.True);
    }
  }

  [Test]
  public async Task FailedAccessAttempts_LockOutAndReset()
  {
    string id = await _host.CreateUserAsync("egor");

    for (var i = 0; i < 3; i++)
    {
      await _host.RunAsync(async users =>
        (await users.AccessFailedAsync((await users.FindByIdAsync(id))!)).AssertSucceeded());
    }

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      Assert.That(await users.IsLockedOutAsync(user), Is.True);
      (await users.SetLockoutEndDateAsync(user, null)).AssertSucceeded();
      (await users.AccessFailedAsync(user)).AssertSucceeded();
    });

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      using (Assert.EnterMultipleScope())
      {
        Assert.That(await users.IsLockedOutAsync(user), Is.False);
        Assert.That(await users.GetAccessFailedCountAsync(user), Is.EqualTo(1));
      }

      (await users.ResetAccessFailedCountAsync(user)).AssertSucceeded();
      (await users.SetLockoutEnabledAsync(user, false)).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored.AccessFailedCount, Is.Zero);
      Assert.That(stored.LockoutEnabled, Is.False);
    }
  }

  [Test]
  public async Task TwoFactor_IsEnabledAndDisabled()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users =>
      (await users.SetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!, true)).AssertSucceeded());
    bool enabled = (await _host.LoadUserAsync(id)).TwoFactorEnabled;

    await _host.RunAsync(async users =>
      (await users.SetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!, false)).AssertSucceeded());
    bool disabled = (await _host.LoadUserAsync(id)).TwoFactorEnabled;

    using (Assert.EnterMultipleScope())
    {
      Assert.That(enabled, Is.True);
      Assert.That(disabled, Is.False);
    }
  }
}
