using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Creating, finding, updating and deleting users through <see cref="UserManager{TUser}"/>.
/// </summary>
public class UserLifecycleTests
{
  private IdentityTestHost<IdentityUser, IdentityRole> _host = null!;

  [SetUp]
  public void SetUp()
  {
    _host = TestHost.Create();
  }

  [TearDown]
  public async Task TearDown()
  {
    await _host.DisposeAsync();
  }

  [Test]
  public async Task CreatedUser_IsFoundByIdNameAndEmail()
  {
    string id = await _host.CreateUserAsync("egor", "egor@example.com");

    await _host.RunAsync(async users =>
    {
      IdentityUser? byId = await users.FindByIdAsync(id);
      IdentityUser? byName = await users.FindByNameAsync("EGOR");
      IdentityUser? byEmail = await users.FindByEmailAsync("Egor@Example.com");

      using (Assert.EnterMultipleScope())
      {
        Assert.That(byId?.UserName, Is.EqualTo("egor"));
        Assert.That(byName?.Id, Is.EqualTo(id));
        Assert.That(byEmail?.Id, Is.EqualTo(id));
        Assert.That(byId, Is.SameAs(byName), "one scope returns one instance per user");
      }
    });
  }

  [Test]
  public async Task UnknownUser_IsNotFound()
  {
    await _host.RunAsync(async users =>
    {
      using (Assert.EnterMultipleScope())
      {
        Assert.That(await users.FindByIdAsync(Guid.NewGuid().ToString()), Is.Null);
        Assert.That(await users.FindByNameAsync("nobody"), Is.Null);
        Assert.That(await users.FindByEmailAsync("nobody@example.com"), Is.Null);
      }
    });
  }

  [Test]
  public async Task DuplicateUserName_IsRejected()
  {
    await _host.CreateUserAsync("egor");

    IdentityResult result = await _host.RunAsync(users => users.CreateAsync(new IdentityUser("Egor")));

    result.AssertFailedWith(nameof(IdentityErrorDescriber.DuplicateUserName));
  }

  [Test]
  public async Task UserWithGuidKey_WithoutId_GetsGeneratedId()
  {
    await using var host = new IdentityTestHost<GuidUser, GuidRole>();

    Guid id = await host.RunAsync(async users =>
    {
      var user = new GuidUser { UserName = "egor" };
      (await users.CreateAsync(user)).AssertSucceeded();
      return user.Id;
    });

    GuidUser? stored = await host.RunAsync(users => users.FindByIdAsync(id.ToString()));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(id, Is.Not.EqualTo(Guid.Empty));
      Assert.That(stored?.UserName, Is.EqualTo("egor"));
    }
  }

  [Test]
  public async Task UpdatedUser_IsPersisted()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      user.PhoneNumber = "+70000000000";
      (await users.SetUserNameAsync(user, "egor2")).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored.UserName, Is.EqualTo("egor2"));
      Assert.That(stored.NormalizedUserName, Is.EqualTo("EGOR2"));
      Assert.That(stored.PhoneNumber, Is.EqualTo("+70000000000"));
    }
  }

  [Test]
  public async Task UserTakenFromUsersQuery_IsUpdated()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users =>
    {
      // Admin pages list users through the queryable, which does not go through the store's tracking
      IdentityUser user = users.Users.Single(u => u.Id == id);
      user.PhoneNumber = "+70000000000";
      (await users.UpdateAsync(user)).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);

    Assert.That(stored.PhoneNumber, Is.EqualTo("+70000000000"));
  }

  [Test]
  public async Task UserTakenFromUsersQuery_ChangedBeforeClaimWasAdded_KeepsAllChanges()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users =>
    {
      IdentityUser user = users.Users.Single(u => u.Id == id);
      user.PhoneNumber = "+70000000000";
      (await users.AddClaimAsync(user, new System.Security.Claims.Claim("role", "admin"))).AssertSucceeded();
    });

    IdentityUser stored = await _host.LoadUserAsync(id);
    IList<System.Security.Claims.Claim> claims = await _host.RunAsync(async users => await users.GetClaimsAsync(stored));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored.PhoneNumber, Is.EqualTo("+70000000000"));
      Assert.That(claims.Select(c => c.Value), Is.EqualTo(new[] { "admin" }));
    }
  }

  [Test]
  public async Task ConcurrentUpdates_SecondFailsWithConcurrencyFailure()
  {
    string id = await _host.CreateUserAsync("egor");

    await using var first = _host.Services.CreateAsyncScope();
    var firstUsers = first.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
    IdentityUser firstUser = (await firstUsers.FindByIdAsync(id))!;

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      user.PhoneNumber = "1";
      (await users.UpdateAsync(user)).AssertSucceeded();
    });

    firstUser.PhoneNumber = "2";
    IdentityResult result = await firstUsers.UpdateAsync(firstUser);

    result.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
    Assert.That((await _host.LoadUserAsync(id)).PhoneNumber, Is.EqualTo("1"));
  }

  [Test]
  public async Task StaleUserFromAnotherScope_FailsWithConcurrencyFailure()
  {
    string id = await _host.CreateUserAsync("egor");
    IdentityUser stale = await _host.LoadUserAsync(id);

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      user.PhoneNumber = "1";
      (await users.UpdateAsync(user)).AssertSucceeded();
    });

    IdentityResult result = await _host.RunAsync(async users =>
    {
      stale.PhoneNumber = "2";
      return await users.UpdateAsync(stale);
    });

    result.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
    Assert.That((await _host.LoadUserAsync(id)).PhoneNumber, Is.EqualTo("1"));
  }

  [Test]
  public async Task UpdatingDeletedUser_FailsWithConcurrencyFailure()
  {
    string id = await _host.CreateUserAsync("egor");
    IdentityUser user = await _host.LoadUserAsync(id);
    await _host.RunAsync(async users => (await users.DeleteAsync((await users.FindByIdAsync(id))!)).AssertSucceeded());

    IdentityResult result = await _host.RunAsync(async users =>
    {
      user.PhoneNumber = "1";
      return await users.UpdateAsync(user);
    });

    result.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
  }

  [Test]
  public async Task DeletedUser_IsRemoved()
  {
    string id = await _host.CreateUserAsync("egor");

    await _host.RunAsync(async users => (await users.DeleteAsync((await users.FindByIdAsync(id))!)).AssertSucceeded());

    Assert.That(await _host.Users.CountDocumentsAsync(FilterDefinition<BsonDocument>.Empty), Is.Zero);
  }

  [Test]
  public async Task DeletingStaleUser_FailsWithConcurrencyFailure()
  {
    string id = await _host.CreateUserAsync("egor");
    IdentityUser stale = await _host.LoadUserAsync(id);

    await _host.RunAsync(async users =>
    {
      IdentityUser user = (await users.FindByIdAsync(id))!;
      (await users.UpdateSecurityStampAsync(user)).AssertSucceeded();
    });

    IdentityResult result = await _host.RunAsync(users => users.DeleteAsync(stale));

    result.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
    Assert.That(await _host.Users.CountDocumentsAsync(FilterDefinition<BsonDocument>.Empty), Is.EqualTo(1));
  }

  [Test]
  public async Task UsersQuery_ReturnsStoredUsers()
  {
    await _host.CreateUserAsync("egor");
    await _host.CreateUserAsync("anton");

    List<string?> names = await _host.RunAsync(users =>
      Task.FromResult(users.Users.OrderBy(u => u.UserName).Select(u => u.UserName).ToList()));

    Assert.That(names, Is.EqualTo(new[] { "anton", "egor" }));
  }
}
