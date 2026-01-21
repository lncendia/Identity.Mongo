using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Model;

/// <summary>
/// MongoDB persistence model that stores an Identity role together with
/// its associated claims in a single document.
/// </summary>
/// <typeparam name="TKey">Type of the role identifier.</typeparam>
/// <typeparam name="TRole">Type of the Identity role.</typeparam>
public class MongoRole<TKey, TRole>
  where TKey : IEquatable<TKey>
  where TRole : IdentityRole<TKey>
{
  /// <summary>
  /// Identifier of the MongoDB document.
  /// Must be equal to <see cref="IdentityRole{TKey}.Id"/>.
  /// </summary>
  public required TKey Id { get; init; }

  /// <summary>
  /// The underlying Identity role.
  /// This model is kept free of MongoDB-specific concerns.
  /// </summary>
  public required TRole Role { get; set; }

  /// <summary>
  /// Claims associated with the role.
  /// </summary>
  public List<IdentityRoleClaim<string>> Claims { get; init; } = [];
}
