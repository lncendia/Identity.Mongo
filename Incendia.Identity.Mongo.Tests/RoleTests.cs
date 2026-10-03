using System.Security.Claims;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Roles, role claims and user roles.
/// </summary>
public class RoleTests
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

  private Task<string> CreateRoleAsync(string name)
  {
    return _host.RunAsync(async (_, roles) =>
    {
      var role = new IdentityRole(name);
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });
  }

  [Test]
  public async Task Role_IsCreatedFoundRenamedAndDeleted()
  {
    string id = await CreateRoleAsync("admin");

    IdentityRole? byName = await _host.RunAsync((_, roles) => roles.FindByNameAsync("ADMIN"));

    await _host.RunAsync(async (_, roles) =>
    {
      IdentityRole role = (await roles.FindByIdAsync(id))!;
      (await roles.SetRoleNameAsync(role, "owner")).AssertSucceeded();
      (await roles.UpdateAsync(role)).AssertSucceeded();
    });

    IdentityRole? renamed = await _host.RunAsync((_, roles) => roles.FindByNameAsync("OWNER"));
    IdentityRole? oldName = await _host.RunAsync((_, roles) => roles.FindByNameAsync("ADMIN"));

    await _host.RunAsync(async (_, roles) => (await roles.DeleteAsync((await roles.FindByIdAsync(id))!)).AssertSucceeded());

    using (Assert.EnterMultipleScope())
    {
      Assert.That(byName?.Id, Is.EqualTo(id));
      Assert.That(renamed?.Id, Is.EqualTo(id));
      Assert.That(oldName, Is.Null);
      Assert.That(await _host.Roles.CountDocumentsAsync(FilterDefinition<BsonDocument>.Empty), Is.Zero);
    }
  }

  [Test]
  public async Task DuplicateRoleName_IsRejected()
  {
    await CreateRoleAsync("admin");

    IdentityResult result = await _host.RunAsync((_, roles) => roles.CreateAsync(new IdentityRole("Admin")));

    result.AssertFailedWith(nameof(IdentityErrorDescriber.DuplicateRoleName));
  }

  [Test]
  public async Task RoleWithGuidKey_WithoutId_GetsGeneratedId()
  {
    await using var host = new IdentityTestHost<GuidUser, GuidRole>();

    Guid id = await host.RunAsync(async (_, roles) =>
    {
      var role = new GuidRole { Name = "admin" };
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });

    GuidRole? stored = await host.RunAsync((_, roles) => roles.FindByIdAsync(id.ToString()));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(id, Is.Not.EqualTo(Guid.Empty));
      Assert.That(stored?.Name, Is.EqualTo("admin"));
    }
  }

  [Test]
  public async Task RoleTakenFromRolesQuery_IsUpdated()
  {
    string id = await CreateRoleAsync("admin");

    await _host.RunAsync(async (_, roles) =>
    {
      IdentityRole role = roles.Roles.Single(r => r.Id == id);
      (await roles.SetRoleNameAsync(role, "owner")).AssertSucceeded();
      (await roles.UpdateAsync(role)).AssertSucceeded();
    });

    IdentityRole? renamed = await _host.RunAsync((_, roles) => roles.FindByIdAsync(id));

    Assert.That(renamed?.Name, Is.EqualTo("owner"));
  }

  [Test]
  public async Task ConcurrentRoleUpdates_SecondFailsWithConcurrencyFailure()
  {
    string id = await CreateRoleAsync("admin");

    await using AsyncServiceScope first = _host.Services.CreateAsyncScope();
    var firstRoles = first.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    IdentityRole firstRole = (await firstRoles.FindByIdAsync(id))!;

    await _host.RunAsync(async (_, roles) =>
    {
      IdentityRole role = (await roles.FindByIdAsync(id))!;
      (await roles.SetRoleNameAsync(role, "owner")).AssertSucceeded();
      (await roles.UpdateAsync(role)).AssertSucceeded();
    });

    (await firstRoles.SetRoleNameAsync(firstRole, "editor")).AssertSucceeded();
    IdentityResult result = await firstRoles.UpdateAsync(firstRole);

    result.AssertFailedWith(nameof(IdentityErrorDescriber.ConcurrencyFailure));
  }

  [Test]
  public async Task RoleClaims_AreAddedAndRemoved()
  {
    string id = await CreateRoleAsync("admin");

    await _host.RunAsync(async (_, roles) =>
    {
      IdentityRole role = (await roles.FindByIdAsync(id))!;
      (await roles.AddClaimAsync(role, new Claim("permission", "read"))).AssertSucceeded();
      (await roles.AddClaimAsync(role, new Claim("permission", "write"))).AssertSucceeded();
    });

    await _host.RunAsync(async (_, roles) =>
      (await roles.RemoveClaimAsync((await roles.FindByIdAsync(id))!, new Claim("permission", "read"))).AssertSucceeded());

    IList<Claim> claims = await _host.RunAsync(async (_, roles) => await roles.GetClaimsAsync((await roles.FindByIdAsync(id))!));

    Assert.That(claims.Select(c => c.Value), Is.EqualTo(new[] { "write" }));
  }

  [Test]
  public async Task UserRoles_AreAssignedQueriedAndRemoved()
  {
    await CreateRoleAsync("admin");
    await CreateRoleAsync("editor");
    string egor = await _host.CreateUserAsync("egor");
    string anton = await _host.CreateUserAsync("anton");

    await _host.RunAsync(async users =>
      (await users.AddToRolesAsync((await users.FindByIdAsync(egor))!, ["admin", "editor"])).AssertSucceeded());
    await _host.RunAsync(async users =>
      (await users.AddToRoleAsync((await users.FindByIdAsync(anton))!, "editor")).AssertSucceeded());

    IList<string> egorRoles = await _host.RunAsync(async users => await users.GetRolesAsync((await users.FindByIdAsync(egor))!));
    bool antonIsAdmin = await _host.RunAsync(async users => await users.IsInRoleAsync((await users.FindByIdAsync(anton))!, "admin"));
    IList<IdentityUser> editors = await _host.RunAsync(users => users.GetUsersInRoleAsync("editor"));

    await _host.RunAsync(async users =>
      (await users.RemoveFromRoleAsync((await users.FindByIdAsync(egor))!, "editor")).AssertSucceeded());
    IList<string> egorRolesAfter = await _host.RunAsync(async users => await users.GetRolesAsync((await users.FindByIdAsync(egor))!));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(egorRoles, Is.EquivalentTo(new[] { "admin", "editor" }));
      Assert.That(antonIsAdmin, Is.False);
      Assert.That(editors.Select(u => u.Id), Is.EquivalentTo(new[] { egor, anton }));
      Assert.That(egorRolesAfter, Is.EqualTo(new[] { "admin" }));
    }
  }

  [Test]
  public async Task AddingUserToSameRoleTwice_IsRejected()
  {
    await CreateRoleAsync("admin");
    string id = await _host.CreateUserAsync("egor");
    await _host.RunAsync(async users => (await users.AddToRoleAsync((await users.FindByIdAsync(id))!, "admin")).AssertSucceeded());

    IdentityResult result = await _host.RunAsync(async users => await users.AddToRoleAsync((await users.FindByIdAsync(id))!, "admin"));

    result.AssertFailedWith(nameof(IdentityErrorDescriber.UserAlreadyInRole));
  }

  [Test]
  public async Task DeletedRole_IsNoLongerReportedForItsUsers()
  {
    string roleId = await CreateRoleAsync("admin");
    string id = await _host.CreateUserAsync("egor");
    await _host.RunAsync(async users => (await users.AddToRoleAsync((await users.FindByIdAsync(id))!, "admin")).AssertSucceeded());

    await _host.RunAsync(async (_, roles) => (await roles.DeleteAsync((await roles.FindByIdAsync(roleId))!)).AssertSucceeded());

    IList<string> userRoles = await _host.RunAsync(async users => await users.GetRolesAsync((await users.FindByIdAsync(id))!));
    bool isAdmin = await _host.RunAsync(async users => await users.IsInRoleAsync((await users.FindByIdAsync(id))!, "admin"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(userRoles, Is.Empty);
      Assert.That(isAdmin, Is.False);
    }
  }

  [Test]
  public async Task AddingUserToUnknownRole_Throws()
  {
    string id = await _host.CreateUserAsync("egor");

    Assert.ThrowsAsync<InvalidOperationException>(() =>
      _host.RunAsync(async users => await users.AddToRoleAsync((await users.FindByIdAsync(id))!, "nobody")));
  }
}
