using MongoDB.Bson;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Users and roles with ObjectId keys: generated on creation and found by their string form.
/// </summary>
public class KeyTypeTests
{
  [Test]
  public async Task UserAndRoleWithObjectIdKeys_WorkEndToEnd()
  {
    await using var host = new IdentityTestHost<ObjectIdUser, ObjectIdRole>();

    ObjectId roleId = await host.RunAsync(async (_, roles) =>
    {
      var role = new ObjectIdRole { Name = "admin" };
      (await roles.CreateAsync(role)).AssertSucceeded();
      return role.Id;
    });

    ObjectId userId = await host.RunAsync(async users =>
    {
      var user = new ObjectIdUser { UserName = "egor" };
      (await users.CreateAsync(user)).AssertSucceeded();
      (await users.AddToRoleAsync(user, "admin")).AssertSucceeded();
      return user.Id;
    });

    ObjectIdUser? user = await host.RunAsync(users => users.FindByIdAsync(userId.ToString()));
    ObjectIdRole? role = await host.RunAsync((_, roles) => roles.FindByIdAsync(roleId.ToString()));
    IList<string> userRoles = await host.RunAsync(async users => await users.GetRolesAsync((await users.FindByIdAsync(userId.ToString()))!));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(userId, Is.Not.EqualTo(ObjectId.Empty));
      Assert.That(roleId, Is.Not.EqualTo(ObjectId.Empty));
      Assert.That(user?.UserName, Is.EqualTo("egor"));
      Assert.That(role?.Name, Is.EqualTo("admin"));
      Assert.That(userRoles, Is.EqualTo(new[] { "admin" }));
    }
  }
}
