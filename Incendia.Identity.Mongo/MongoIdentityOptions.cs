using MongoDB.Driver;

namespace Incendia.Identity.Mongo;

/// <summary>
/// Options for configuring MongoDB Identity stores.
/// </summary>
public class MongoIdentityOptions
{
  /// <summary>
  /// The MongoDB database instance to use.
  /// </summary>
  public IMongoDatabase? Database { get; set; }

  /// <summary>
  /// The name of the users collection. Defaults to "Users".
  /// </summary>
  public string UsersCollection { get; set; } = "Users";

  /// <summary>
  /// The name of the roles collection. Defaults to "Roles".
  /// </summary>
  public string RolesCollection { get; set; } = "Roles";

  /// <summary>
  /// Creates the indexes used by the stores when the application starts (requires a generic host): unique indexes on
  /// normalized user names, role names and passkey credential ids, and lookup indexes for emails, logins, roles and
  /// claims. Disabled by default: creating a unique index fails if the collection already contains duplicates.
  /// </summary>
  public bool CreateIndexes { get; set; }
}
