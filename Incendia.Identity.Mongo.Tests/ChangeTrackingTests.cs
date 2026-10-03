using System.Security.Claims;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Checks the exact write sent for every kind of change: only the changed fields and array elements are written,
/// and every write is guarded by the concurrency stamp the user had when it was loaded.
/// </summary>
public class ChangeTrackingTests
{
  private const string GuardedFilter = "{ \"_id\" : \"*\", \"User.ConcurrencyStamp\" : \"*\" }";

  private IdentityTestHost<IdentityUser, IdentityRole> _host = null!;
  private string _id = null!;

  [SetUp]
  public async Task SetUp()
  {
    _host = TestHost.Create();
    _id = await _host.CreateUserAsync("egor", "egor@example.com");
    _host.TakeWrites();
  }

  [TearDown]
  public async Task TearDown()
  {
    await _host.DisposeAsync();
  }

  /// <summary>
  /// Runs a change in a new scope and returns the single update it sent, checking it is guarded by the stamp.
  /// </summary>
  private async Task<WriteStatement> ChangeAsync(Func<UserManager<IdentityUser>, IdentityUser, Task<IdentityResult>> change)
  {
    await _host.RunAsync(async users => (await change(users, (await users.FindByIdAsync(_id))!)).AssertSucceeded());

    IReadOnlyList<WriteStatement> writes = _host.TakeWrites();
    Assert.That(writes, Has.Count.EqualTo(1), string.Join("\n", writes));
    Assert.That(writes[0].FilterJson, Is.EqualTo(GuardedFilter), "the write must be guarded by the concurrency stamp");
    return writes[0];
  }

  private Task<BsonDocument> ReadStoredAsync()
  {
    return _host.Users.Find(FilterDefinition<BsonDocument>.Empty).SingleAsync();
  }

  [Test]
  public async Task Claims_AreWrittenAsSingleElements()
  {
    WriteStatement add = await ChangeAsync((u, x) => u.AddClaimAsync(x, new Claim("tier", "gold")));
    WriteStatement addMany = await ChangeAsync((u, x) => u.AddClaimsAsync(x, [new Claim("lang", "ru"), new Claim("team", "a")]));
    WriteStatement remove = await ChangeAsync((u, x) => u.RemoveClaimAsync(x, new Claim("lang", "ru")));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(add.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$push\" : { \"Claims\" : { \"ClaimType\" : \"tier\", \"ClaimValue\" : \"gold\" } } }"));
      Assert.That(addMany.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$push\" : { \"Claims\" : { \"$each\" : [{ \"ClaimType\" : \"lang\", \"ClaimValue\" : \"ru\" }, { \"ClaimType\" : \"team\", \"ClaimValue\" : \"a\" }] } } }"));
      Assert.That(remove.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$pull\" : { \"Claims\" : { \"ClaimType\" : \"lang\", \"ClaimValue\" : \"ru\" } } }"));
    }
  }

  [Test]
  public async Task ReplacedClaim_RewritesClaimsUnderTheStampGuard()
  {
    await ChangeAsync((u, x) => u.AddClaimsAsync(x, [new Claim("tier", "silver"), new Claim("lang", "ru")]));

    // Removing and adding an element of the same array cannot be one MongoDB update, so the array is replaced;
    // the concurrency stamp in the filter still prevents overwriting a concurrent change
    WriteStatement replace = await ChangeAsync((u, x) => u.ReplaceClaimAsync(x, new Claim("tier", "silver"), new Claim("tier", "gold")));

    Assert.That(replace.UpdateJson, Is.EqualTo(
      "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\", \"Claims\" : " +
      "[{ \"ClaimType\" : \"tier\", \"ClaimValue\" : \"gold\" }, { \"ClaimType\" : \"lang\", \"ClaimValue\" : \"ru\" }] } }"));
  }

  [Test]
  public async Task Logins_AreWrittenAsSingleElements()
  {
    WriteStatement add = await ChangeAsync((u, x) => u.AddLoginAsync(x, new UserLoginInfo("Google", "g-1", "Google")));
    await ChangeAsync((u, x) => u.AddLoginAsync(x, new UserLoginInfo("GitHub", "h-1", "GitHub")));
    WriteStatement remove = await ChangeAsync((u, x) => u.RemoveLoginAsync(x, "Google", "g-1"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(add.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$push\" : { \"Logins\" : { \"LoginProvider\" : \"Google\", \"ProviderKey\" : \"g-1\", \"ProviderDisplayName\" : \"Google\" } } }"));

      // UserManager also rotates the security stamp when a login is removed
      Assert.That(remove.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.SecurityStamp\" : \"*\", \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$pull\" : { \"Logins\" : { \"LoginProvider\" : \"Google\", \"ProviderKey\" : \"g-1\", \"ProviderDisplayName\" : \"Google\" } } }"));
    }
  }

  [Test]
  public async Task Tokens_AreAddedReplacedAndRemoved()
  {
    WriteStatement add = await ChangeAsync((u, x) => u.SetAuthenticationTokenAsync(x, "Google", "access_token", "v1"));
    WriteStatement update = await ChangeAsync((u, x) => u.SetAuthenticationTokenAsync(x, "Google", "access_token", "v2"));
    WriteStatement remove = await ChangeAsync((u, x) => u.RemoveAuthenticationTokenAsync(x, "Google", "access_token"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(add.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$push\" : { \"Tokens\" : { \"LoginProvider\" : \"Google\", \"Name\" : \"access_token\", \"Value\" : \"v1\" } } }"));
      Assert.That(update.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\", " +
        "\"Tokens\" : [{ \"LoginProvider\" : \"Google\", \"Name\" : \"access_token\", \"Value\" : \"v2\" }] } }"));
      Assert.That(remove.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$pull\" : { \"Tokens\" : { \"LoginProvider\" : \"Google\", \"Name\" : \"access_token\", \"Value\" : \"v2\" } } }"));
    }
  }

  [Test]
  public async Task UserRoles_AreWrittenAsSingleElements()
  {
    string roleId = await _host.RunAsync(async (_, roles) =>
    {
      var role = new IdentityRole("admin");
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });
    _host.TakeWrites();

    WriteStatement add = await ChangeAsync((u, x) => u.AddToRoleAsync(x, "admin"));
    WriteStatement remove = await ChangeAsync((u, x) => u.RemoveFromRoleAsync(x, "admin"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(add.UpdateJson, Is.EqualTo(
        $"{{ \"$set\" : {{ \"User.ConcurrencyStamp\" : \"*\" }}, \"$push\" : {{ \"Roles\" : \"{roleId}\" }} }}"));
      Assert.That(remove.UpdateJson, Is.EqualTo(
        $"{{ \"$set\" : {{ \"User.ConcurrencyStamp\" : \"*\" }}, \"$pull\" : {{ \"Roles\" : \"{roleId}\" }} }}"));
    }
  }

  [Test]
  public async Task UserFields_OnlyChangedOnesAreWritten()
  {
    WriteStatement email = await ChangeAsync((u, x) => u.SetEmailAsync(x, "new@example.com"));
    WriteStatement failed = await ChangeAsync((u, x) => u.AccessFailedAsync(x));
    WriteStatement nothing = await ChangeAsync((u, x) => u.UpdateAsync(x));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(email.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.Email\" : \"new@example.com\", \"User.NormalizedEmail\" : \"NEW@EXAMPLE.COM\", " +
        "\"User.SecurityStamp\" : \"*\", \"User.ConcurrencyStamp\" : \"*\" } }"));
      Assert.That(failed.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\", \"User.AccessFailedCount\" : 1 } }"));
      Assert.That(nothing.UpdateJson, Is.EqualTo("{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" } }"));
    }
  }

  [Test]
  public async Task EveryUpdate_IsFilteredByTheStampTheUserWasLoadedWith()
  {
    string? before = (await ReadStoredAsync())["User"]["ConcurrencyStamp"].AsString;

    WriteStatement write = await ChangeAsync((u, x) => u.SetPhoneNumberAsync(x, "+70000000000"));
    string? after = (await ReadStoredAsync())["User"]["ConcurrencyStamp"].AsString;

    using (Assert.EnterMultipleScope())
    {
      Assert.That(write.Filter["User.ConcurrencyStamp"].AsString, Is.EqualTo(before));
      Assert.That(write.Update!["$set"]["User.ConcurrencyStamp"].AsString, Is.EqualTo(after).And.Not.EqualTo(before));
    }
  }

  [Test]
  public async Task ConcurrentClaimChanges_SecondIsRejectedAndNothingIsLost()
  {
    await using var first = _host.Services.CreateAsyncScope();
    var firstUsers = first.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
    IdentityUser firstUser = (await firstUsers.FindByIdAsync(_id))!;

    await _host.RunAsync(async users =>
      (await users.AddClaimAsync((await users.FindByIdAsync(_id))!, new Claim("tier", "gold"))).AssertSucceeded());

    IdentityResult second = await firstUsers.AddClaimAsync(firstUser, new Claim("lang", "ru"));
    IList<Claim> claims = await _host.RunAsync(async users => await users.GetClaimsAsync((await users.FindByIdAsync(_id))!));

    using (Assert.EnterMultipleScope())
    {
      second.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
      Assert.That(claims.Select(c => $"{c.Type}={c.Value}"), Is.EqualTo(new[] { "tier=gold" }));
    }
  }

  [Test]
  public async Task NestedObjectOfCustomUser_IsWrittenFieldByField()
  {
    await using var host = new IdentityTestHost<ProfileUser, IdentityRole>(
      configureModel: model => model.Entity<ProfileUser>(e => e.Property(u => u.Profile).IsChild()));

    string id = await host.RunAsync(async users =>
    {
      var user = new ProfileUser { UserName = "egor", Profile = new Profile { City = "Moscow", About = "hi" } };
      (await users.CreateAsync(user)).AssertSucceeded();
      return user.Id;
    });
    host.TakeWrites();

    await host.RunAsync(async users =>
    {
      ProfileUser user = (await users.FindByIdAsync(id))!;
      user.Profile.City = "Kazan";
      (await users.UpdateAsync(user)).AssertSucceeded();
    });

    WriteStatement write = host.TakeWrites().Single();

    Assert.That(write.UpdateJson, Is.EqualTo(
      "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\", \"User.Profile.City\" : \"Kazan\" } }"));
  }

  [Test]
  public async Task FullLifecycle_EveryChangeEndsUpInTheStoredDocument()
  {
    string roleId = await _host.RunAsync(async (_, roles) =>
    {
      var role = new IdentityRole("admin");
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });
    _host.TakeWrites();

    await ChangeAsync((u, x) => u.AddClaimsAsync(x, [new Claim("tier", "silver"), new Claim("lang", "ru"), new Claim("team", "a")]));
    await ChangeAsync((u, x) => u.RemoveClaimAsync(x, new Claim("team", "a")));
    await ChangeAsync((u, x) => u.ReplaceClaimAsync(x, new Claim("tier", "silver"), new Claim("tier", "gold")));
    await ChangeAsync((u, x) => u.AddLoginAsync(x, new UserLoginInfo("Google", "g-1", "Google")));
    await ChangeAsync((u, x) => u.AddLoginAsync(x, new UserLoginInfo("GitHub", "h-1", "GitHub")));
    await ChangeAsync((u, x) => u.RemoveLoginAsync(x, "GitHub", "h-1"));
    await ChangeAsync((u, x) => u.SetAuthenticationTokenAsync(x, "Google", "access_token", "v1"));
    await ChangeAsync((u, x) => u.SetAuthenticationTokenAsync(x, "Google", "refresh_token", "r1"));
    await ChangeAsync((u, x) => u.SetAuthenticationTokenAsync(x, "Google", "access_token", "v2"));
    await ChangeAsync((u, x) => u.AddToRoleAsync(x, "admin"));
    await ChangeAsync((u, x) => u.SetPhoneNumberAsync(x, "+70000000000"));
    await ChangeAsync((u, x) => u.SetTwoFactorEnabledAsync(x, true));

    BsonDocument stored = await ReadStoredAsync();

    string[] Values(string array, params string[] fields) =>
      stored[array].AsBsonArray.Select(e => string.Join("|", fields.Select(f => e[f].ToString()))).ToArray();

    using (Assert.EnterMultipleScope())
    {
      Assert.That(Values("Claims", "ClaimType", "ClaimValue"), Is.EqualTo(new[] { "tier|gold", "lang|ru" }));
      Assert.That(Values("Logins", "LoginProvider", "ProviderKey"), Is.EqualTo(new[] { "Google|g-1" }));
      Assert.That(Values("Tokens", "Name", "Value"), Is.EquivalentTo(new[] { "access_token|v2", "refresh_token|r1" }));
      Assert.That(stored["Roles"].AsBsonArray.Select(r => r.AsString), Is.EqualTo(new[] { roleId }));
      Assert.That(stored["User"]["PhoneNumber"].AsString, Is.EqualTo("+70000000000"));
      Assert.That(stored["User"]["TwoFactorEnabled"].AsBoolean, Is.True);
      Assert.That(stored["User"]["Email"].AsString, Is.EqualTo("egor@example.com"));
    }
  }

#if NET10_0_OR_GREATER
  private static UserPasskeyInfo Passkey(byte id, uint signCount, string name)
  {
    return new UserPasskeyInfo([id, 7], [9], new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero), signCount, ["usb"],
      isUserVerified: true, isBackupEligible: false, isBackedUp: false, [1], [2])
    {
      Name = name
    };
  }

  [Test]
  public async Task Passkeys_AreAddressedByCredentialId()
  {
    WriteStatement add = await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(1, 1, "laptop")));
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(2, 1, "phone")));
    WriteStatement update = await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(2, 5, "work phone")));
    WriteStatement remove = await ChangeAsync((u, x) => u.RemovePasskeyAsync(x, [1, 7]));

    var credential = new BsonBinaryData([2, 7]);

    using (Assert.EnterMultipleScope())
    {
      // One write per change, together with the new concurrency stamp
      Assert.That(add.Update!["$push"]["Passkeys"]["Data"]["Name"].AsString, Is.EqualTo("laptop"));
      Assert.That(add.Update!["$set"].AsBsonDocument.Names, Is.EqualTo(new[] { "User.ConcurrencyStamp" }));

      // Only the changed fields of the passkey, found by its credential id
      Assert.That(update.Update!["$set"].AsBsonDocument.Names, Is.EquivalentTo(new[]
      {
        "User.ConcurrencyStamp", "Passkeys.$[i0].Data.Name", "Passkeys.$[i0].Data.SignCount"
      }));
      Assert.That(update.ArrayFilters, Is.EqualTo(new BsonArray { new BsonDocument("i0.CredentialId", credential) }));

      Assert.That(remove.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"User.ConcurrencyStamp\" : \"*\" }, " +
        "\"$pull\" : { \"Passkeys\" : { \"CredentialId\" : { \"$in\" : [{ \"$binary\" : { \"base64\" : \"AQc=\", \"subType\" : \"00\" } }] } } } }"));
    }
  }

  [Test]
  public async Task StalePasskeyRemoval_FailsWithConcurrencyFailure_AndSucceedsAfterReload()
  {
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(1, 1, "laptop")));

    // The page removing the passkey loaded the user before a sign-in updated the sign count
    await using AsyncServiceScope removing = _host.Services.CreateAsyncScope();
    var removingUsers = removing.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
    IdentityUser user = (await removingUsers.FindByIdAsync(_id))!;

    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(1, 2, "laptop")));

    IdentityResult stale = await removingUsers.RemovePasskeyAsync(user, [1, 7]);
    int afterStale = (await ReadStoredAsync())["Passkeys"].AsBsonArray.Count;
    _host.TakeWrites();

    await ChangeAsync((u, x) => u.RemovePasskeyAsync(x, [1, 7]));
    int afterReload = (await ReadStoredAsync())["Passkeys"].AsBsonArray.Count;

    using (Assert.EnterMultipleScope())
    {
      stale.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
      Assert.That(afterStale, Is.EqualTo(1));
      Assert.That(afterReload, Is.Zero);
    }
  }

  [Test]
  public async Task PasskeyChanges_KeepOtherPasskeysUntouched()
  {
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(1, 1, "laptop")));
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(2, 1, "phone")));
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(3, 1, "key")));

    await ChangeAsync((u, x) => u.RemovePasskeyAsync(x, [1, 7]));
    await ChangeAsync((u, x) => u.AddOrUpdatePasskeyAsync(x, Passkey(3, 4, "yubikey")));

    BsonArray passkeys = (await ReadStoredAsync())["Passkeys"].AsBsonArray;

    Assert.That(passkeys.Select(p => $"{p["Data"]["Name"]}:{p["Data"]["SignCount"]}"),
      Is.EqualTo(new[] { "phone:1", "yubikey:4" }));
  }
#endif
}
