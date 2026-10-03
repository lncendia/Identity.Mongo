using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo.Model;

/// <summary>
/// MongoDB persistence model that stores an Identity user together with
/// all related authentication data in a single document.
/// </summary>
/// <typeparam name="TKey"> Type of the user identifier.</typeparam>
/// <typeparam name="TUser"> Type of the Identity user.</typeparam>
public class MongoUser<TKey, TUser>
  where TKey : IEquatable<TKey>
  where TUser : IdentityUser<TKey>
{
  /// <summary>
  /// Identifier of the MongoDB document.
  /// Must be equal to <see cref="IdentityUser{TKey}.Id"/>.
  /// </summary>
  public required TKey Id { get; init; }

  /// <summary>
  /// The underlying Identity user.
  /// This model is kept free of MongoDB-specific concerns.
  /// </summary>
  public required TUser User { get; set; }

  /// <summary>
  /// Collection of role names assigned to the user.
  /// </summary>
  public List<string> Roles { get; init; } = [];

  /// <summary>
  /// Claims associated with the user.
  /// </summary>
  public List<IdentityUserClaim<string>> Claims { get; init; } = [];

  /// <summary>
  /// External login providers linked to the user.
  /// </summary>
  public List<IdentityUserLogin<string>> Logins { get; init; } = [];

  /// <summary>
  /// Authentication tokens associated with the user.
  /// </summary>
  public List<IdentityUserToken<string>> Tokens { get; init; } = [];

#if NET10_0_OR_GREATER
  /// <summary>
  /// Passkey information for the user, e.g., FIDO2/WebAuthn credentials used for passwordless authentication.
  /// </summary>
  public List<IdentityUserPasskey<string>> Passkeys { get; init; } = [];
#endif
}
