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
}
