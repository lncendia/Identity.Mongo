using System.Security.Claims;

using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Checks the exact write sent for role changes.
/// </summary>
public class RoleChangeTrackingTests
{
  private const string GuardedFilter = "{ \"_id\" : \"*\", \"Role.ConcurrencyStamp\" : \"*\" }";

  private IdentityTestHost<IdentityUser, IdentityRole> _host = null!;
  private string _id = null!;

  [SetUp]
  public async Task SetUp()
  {
    _host = TestHost.Create();
    _id = await _host.RunAsync(async (_, roles) =>
    {
      var role = new IdentityRole("admin");
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });
    _host.TakeWrites();
  }

  [TearDown]
  public async Task TearDown()
  {
    await _host.DisposeAsync();
  }

  private async Task<WriteStatement> ChangeAsync(Func<RoleManager<IdentityRole>, IdentityRole, Task<IdentityResult>> change)
  {
    await _host.RunAsync(async (_, roles) => (await change(roles, (await roles.FindByIdAsync(_id))!)).AssertSucceeded());

    IReadOnlyList<WriteStatement> writes = _host.TakeWrites();
    Assert.That(writes, Has.Count.EqualTo(1), string.Join("\n", writes));
    Assert.That(writes[0].FilterJson, Is.EqualTo(GuardedFilter), "the write must be guarded by the concurrency stamp");
    return writes[0];
  }

  [Test]
  public async Task RenamedRole_WritesOnlyNameFields()
  {
    WriteStatement rename = await ChangeAsync(async (roles, role) =>
    {
      (await roles.SetRoleNameAsync(role, "owner")).AssertSucceeded();
      return await roles.UpdateAsync(role);
    });

    Assert.That(rename.UpdateJson, Is.EqualTo(
      "{ \"$set\" : { \"Role.Name\" : \"owner\", \"Role.NormalizedName\" : \"OWNER\", \"Role.ConcurrencyStamp\" : \"*\" } }"));
  }

  [Test]
  public async Task RoleClaims_AreWrittenAsSingleElements()
  {
    WriteStatement add = await ChangeAsync((roles, role) => roles.AddClaimAsync(role, new Claim("permission", "read")));
    WriteStatement remove = await ChangeAsync((roles, role) => roles.RemoveClaimAsync(role, new Claim("permission", "read")));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(add.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"Role.ConcurrencyStamp\" : \"*\" }, " +
        "\"$push\" : { \"Claims\" : { \"ClaimType\" : \"permission\", \"ClaimValue\" : \"read\" } } }"));
      Assert.That(remove.UpdateJson, Is.EqualTo(
        "{ \"$set\" : { \"Role.ConcurrencyStamp\" : \"*\" }, " +
        "\"$pull\" : { \"Claims\" : { \"ClaimType\" : \"permission\", \"ClaimValue\" : \"read\" } } }"));
    }
  }
}
