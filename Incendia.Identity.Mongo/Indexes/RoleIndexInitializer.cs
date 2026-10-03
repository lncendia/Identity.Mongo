using Incendia.Identity.Mongo.Model;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Hosting;

using MongoDB.Bson;
using MongoDB.Driver;

namespace Incendia.Identity.Mongo.Indexes;

/// <summary>
/// Creates the indexes of the roles collection on application start.
/// </summary>
internal sealed class RoleIndexInitializer<TKey, TRole>(IMongoCollection<MongoRole<TKey, TRole>> roles) : IHostedService
  where TKey : IEquatable<TKey>
  where TRole : IdentityRole<TKey>
{
  public Task StartAsync(CancellationToken cancellationToken)
  {
    var index = new CreateIndexModel<MongoRole<TKey, TRole>>(
      Builders<MongoRole<TKey, TRole>>.IndexKeys.Ascending("Role.NormalizedName"),
      new CreateIndexOptions<MongoRole<TKey, TRole>>
      {
        Unique = true,
        PartialFilterExpression = Builders<MongoRole<TKey, TRole>>.Filter.Type("Role.NormalizedName", BsonType.String)
      });

    return roles.Indexes.CreateOneAsync(index, cancellationToken: cancellationToken);
  }

  public Task StopAsync(CancellationToken cancellationToken)
  {
    return Task.CompletedTask;
  }
}
