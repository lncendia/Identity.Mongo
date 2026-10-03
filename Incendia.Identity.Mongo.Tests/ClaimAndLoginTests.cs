using System.Security.Claims;

using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// User claims and external logins.
/// </summary>
public class ClaimAndLoginTests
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

  private Task<string[]> GetClaimsAsync()
  {
    return _host.RunAsync(async users =>
      (await users.GetClaimsAsync((await users.FindByIdAsync(_id))!)).Select(c => $"{c.Type}={c.Value}").ToArray());
  }

  private Task ChangeAsync(Func<UserManager<IdentityUser>, IdentityUser, Task<IdentityResult>> change)
  {
    return _host.RunAsync(async users => (await change(users, (await users.FindByIdAsync(_id))!)).AssertSucceeded());
  }

  [Test]
  public async Task Claims_AreAddedAndRemoved()
  {
    await ChangeAsync((users, user) => users.AddClaimsAsync(user, [new Claim("role", "admin"), new Claim("tier", "gold")]));
    string[] added = await GetClaimsAsync();

    await ChangeAsync((users, user) => users.RemoveClaimAsync(user, new Claim("role", "admin")));
    string[] removed = await GetClaimsAsync();

    using (Assert.EnterMultipleScope())
    {
      Assert.That(added, Is.EquivalentTo(new[] { "role=admin", "tier=gold" }));
      Assert.That(removed, Is.EqualTo(new[] { "tier=gold" }));
    }
  }

  [Test]
  public async Task Claim_IsReplaced()
  {
    await ChangeAsync((users, user) => users.AddClaimsAsync(user, [new Claim("tier", "silver"), new Claim("lang", "ru")]));

    await ChangeAsync((users, user) => users.ReplaceClaimAsync(user, new Claim("tier", "silver"), new Claim("tier", "gold")));

    Assert.That(await GetClaimsAsync(), Is.EquivalentTo(new[] { "tier=gold", "lang=ru" }));
  }

  [Test]
  public async Task UsersForClaim_AreFound()
  {
    string other = await _host.CreateUserAsync("anton");
    await ChangeAsync((users, user) => users.AddClaimAsync(user, new Claim("tier", "gold")));

    IList<IdentityUser> found = await _host.RunAsync(users => users.GetUsersForClaimAsync(new Claim("tier", "gold")));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(found.Select(u => u.Id), Is.EqualTo(new[] { _id }));
      Assert.That(found.Select(u => u.Id), Does.Not.Contain(other));
    }
  }

  [Test]
  public async Task Logins_AreAddedFoundAndRemoved()
  {
    await ChangeAsync((users, user) => users.AddLoginAsync(user, new UserLoginInfo("Google", "g-1", "Google")));
    await ChangeAsync((users, user) => users.AddLoginAsync(user, new UserLoginInfo("GitHub", "h-1", "GitHub")));

    IdentityUser? byLogin = await _host.RunAsync(users => users.FindByLoginAsync("Google", "g-1"));
    string[] logins = await _host.RunAsync(async users =>
      (await users.GetLoginsAsync((await users.FindByIdAsync(_id))!)).Select(l => $"{l.LoginProvider}:{l.ProviderKey}").ToArray());

    await ChangeAsync((users, user) => users.RemoveLoginAsync(user, "Google", "g-1"));

    IdentityUser? afterRemoval = await _host.RunAsync(users => users.FindByLoginAsync("Google", "g-1"));
    IdentityUser? other = await _host.RunAsync(users => users.FindByLoginAsync("GitHub", "h-1"));

    using (Assert.EnterMultipleScope())
    {
      Assert.That(byLogin?.Id, Is.EqualTo(_id));
      Assert.That(logins, Is.EquivalentTo(new[] { "Google:g-1", "GitHub:h-1" }));
      Assert.That(afterRemoval, Is.Null);
      Assert.That(other?.Id, Is.EqualTo(_id));
    }
  }

  [Test]
  public async Task Login_OfAnotherUser_IsRejected()
  {
    string other = await _host.CreateUserAsync("anton");
    await ChangeAsync((users, user) => users.AddLoginAsync(user, new UserLoginInfo("Google", "g-1", "Google")));

    IdentityResult result = await _host.RunAsync(async users =>
      await users.AddLoginAsync((await users.FindByIdAsync(other))!, new UserLoginInfo("Google", "g-1", "Google")));

    result.AssertFailedWith(nameof(IdentityErrorDescriber.LoginAlreadyAssociated));
  }
}
