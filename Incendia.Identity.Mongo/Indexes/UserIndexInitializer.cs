using Incendia.Identity.Mongo.Model;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Hosting;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Indexes;

/// <summary>
/// Creates the indexes of the users collection on application start.
/// </summary>
/// <remarks>
/// <see cref="UserManager{TUser}"/> checks that a user name is free before creating a user, so two registrations
/// running at the same time can both pass the check. The unique index makes the second insert fail instead.
/// </remarks>
internal sealed class UserIndexInitializer<TKey, TUser>(IMongoCollection<MongoUser<TKey, TUser>> users) : IHostedService
  where TKey : IEquatable<TKey>
  where TUser : IdentityUser<TKey>
{
  public Task StartAsync(CancellationToken cancellationToken)
  {
    IndexKeysDefinitionBuilder<MongoUser<TKey, TUser>> keys = Builders<MongoUser<TKey, TUser>>.IndexKeys;
    FilterDefinitionBuilder<MongoUser<TKey, TUser>> filter = Builders<MongoUser<TKey, TUser>>.Filter;

    var indexes = new List<CreateIndexModel<MongoUser<TKey, TUser>>>
    {
      // Unique among users that have a name; field paths are resolved through the class map by the driver
      new(keys.Ascending("User.NormalizedUserName"), new CreateIndexOptions<MongoUser<TKey, TUser>>
      {
        Unique = true,
        PartialFilterExpression = filter.Type("User.NormalizedUserName", BsonType.String)
      }),

      // Not unique: unique emails are optional in Identity (IdentityOptions.User.RequireUniqueEmail)
      new(keys.Ascending("User.NormalizedEmail")),
      new(keys.Ascending("Logins.LoginProvider").Ascending("Logins.ProviderKey")),
      new(keys.Ascending("Roles")),
      new(keys.Ascending("Claims.ClaimType").Ascending("Claims.ClaimValue"))
    };

#if NET10_0_OR_GREATER
    indexes.Add(new CreateIndexModel<MongoUser<TKey, TUser>>(keys.Ascending("Passkeys.CredentialId"),
      new CreateIndexOptions<MongoUser<TKey, TUser>>
      {
        Unique = true,
        PartialFilterExpression = filter.Exists("Passkeys.CredentialId")
      }));
#endif

    return users.Indexes.CreateManyAsync(indexes, cancellationToken);
  }

  public Task StopAsync(CancellationToken cancellationToken)
  {
    return Task.CompletedTask;
  }
}
