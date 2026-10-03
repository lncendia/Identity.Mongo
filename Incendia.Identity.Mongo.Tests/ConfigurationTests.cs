using Incendia.Identity.Mongo.Model;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Registration options: custom model configuration, user-only mode, personal data protection and indexes.
/// </summary>
public class ConfigurationTests
{
  private static async Task<string> CreateProfileUserAsync(IdentityTestHost<ProfileUser, IdentityRole> host)
  {
    return await host.RunAsync(async users =>
    {
      var user = new ProfileUser { UserName = "egor", Profile = new Profile { City = "Moscow" } };
      (await users.CreateAsync(user)).AssertSucceeded();
      return user.Id;
    });
  }

  private static async Task<string?> ChangeCityInPlaceAsync(IdentityTestHost<ProfileUser, IdentityRole> host, string id)
  {
    await host.RunAsync(async users =>
    {
      ProfileUser user = (await users.FindByIdAsync(id))!;
      user.Profile.City = "Kazan";
      (await users.UpdateAsync(user)).AssertSucceeded();
    });

    return await host.RunAsync(async users => (await users.FindByIdAsync(id))!.Profile.City);
  }

  [Test]
  public async Task ModelConfiguration_PassedToAddMongoStores_IsApplied()
  {
    await using var host = new IdentityTestHost<ProfileUser, IdentityRole>(
      configureModel: model => model.Entity<ProfileUser>(e => e.Property(u => u.Profile).IsChild()));
    string id = await CreateProfileUserAsync(host);

    // Without IsChild() a nested object changed in place is not detected
    Assert.That(await ChangeCityInPlaceAsync(host, id), Is.EqualTo("Kazan"));
  }

  [Test]
  public async Task ModelBuilder_RegisteredBeforeAddMongoStores_IsUsed()
  {
    var builder = new IdentityModelBuilder();
    builder.Entity<ProfileUser>(e => e.Property(u => u.Profile).IsChild());

    await using var host = new IdentityTestHost<ProfileUser, IdentityRole>(
      configureServices: services => services.AddSingleton(builder));
    string id = await CreateProfileUserAsync(host);

    using (Assert.EnterMultipleScope())
    {
      Assert.That(await ChangeCityInPlaceAsync(host, id), Is.EqualTo("Kazan"));
      Assert.That(host.Services.GetRequiredService<IdentityModelBuilder>(), Is.SameAs(builder));
    }
  }

  [Test]
  public async Task UserOnlyMode_WorksWithoutRoles()
  {
    await using var host = new IdentityTestHost<IdentityUser, IdentityRole>(withRoles: false);

    string id = await host.CreateUserAsync("egor");
    await host.RunAsync(async users =>
      (await users.SetEmailAsync((await users.FindByIdAsync(id))!, "egor@example.com")).AssertSucceeded());

    IdentityUser? stored = await host.RunAsync(users => users.FindByEmailAsync("EGOR@EXAMPLE.COM"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(stored?.Id, Is.EqualTo(id));
      Assert.That(host.Services.GetService<IRoleStore<IdentityRole>>(), Is.Null);
    }
  }

  [Test]
  public async Task ProtectingPersonalData_IsRejected()
  {
    // The stores do not encrypt personal data, so they must not claim support for it
    await using var host = new IdentityTestHost<IdentityUser, IdentityRole>(
      configureIdentity: options => options.Stores.ProtectPersonalData = true);

    await using AsyncServiceScope scope = host.Services.CreateAsyncScope();

    Assert.Throws<InvalidOperationException>(() => scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>());
  }

  [Test]
  public async Task Indexes_AreCreatedWhenRequested()
  {
    await using var host = new IdentityTestHost<IdentityUser, IdentityRole>(options => options.CreateIndexes = true);
    foreach (IHostedService service in host.Services.GetServices<IHostedService>()) await service.StartAsync(default);

    string[] userIndexes = (await (await host.Users.Indexes.ListAsync()).ToListAsync()).Select(i => i["name"].AsString).ToArray();
    string[] roleIndexes = (await (await host.Roles.Indexes.ListAsync()).ToListAsync()).Select(i => i["name"].AsString).ToArray();

    using (Assert.EnterMultipleScope())
    {
      Assert.That(userIndexes, Is.SupersetOf(new[]
      {
        "User.NormalizedUserName_1", "User.NormalizedEmail_1", "Logins.LoginProvider_1_Logins.ProviderKey_1", "Roles_1",
        "Claims.ClaimType_1_Claims.ClaimValue_1"
      }));
#if NET10_0_OR_GREATER
      Assert.That(userIndexes, Does.Contain("Passkeys.CredentialId_1"));
#endif
      Assert.That(roleIndexes, Does.Contain("Role.NormalizedName_1"));
    }
  }

  [Test]
  public async Task UniqueUserNameIndex_RejectsDuplicateCreatedConcurrently()
  {
    await using var host = new IdentityTestHost<IdentityUser, IdentityRole>(options => options.CreateIndexes = true);
    foreach (IHostedService service in host.Services.GetServices<IHostedService>()) await service.StartAsync(default);

    // Two registrations that both passed the uniqueness check of UserManager
    await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
    var store = scope.ServiceProvider.GetRequiredService<IUserStore<IdentityUser>>();
    (await store.CreateAsync(new IdentityUser("egor") { NormalizedUserName = "EGOR" }, default)).AssertSucceeded();

    await using AsyncServiceScope other = host.Services.CreateAsyncScope();
    var otherStore = other.ServiceProvider.GetRequiredService<IUserStore<IdentityUser>>();

    Assert.ThrowsAsync<MongoBulkWriteException<MongoUser<string, IdentityUser>>>(() =>
      otherStore.CreateAsync(new IdentityUser("Egor") { NormalizedUserName = "EGOR" }, default));
  }

  [Test]
  public async Task Indexes_AreNotCreatedByDefault()
  {
    await using var host = new IdentityTestHost<IdentityUser, IdentityRole>();
    await host.CreateUserAsync("egor");

    List<BsonDocument> indexes = await (await host.Users.Indexes.ListAsync()).ToListAsync();

    using (Assert.EnterMultipleScope())
    {
      Assert.That(indexes.Select(i => i["name"].AsString), Is.EqualTo(new[] { "_id_" }));
      Assert.That(host.Services.GetServices<IHostedService>().Select(s => s.GetType().Namespace), Has.None.EqualTo("Incendia.Identity.Mongo.Indexes"));
    }
  }
}
