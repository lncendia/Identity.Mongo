using Microsoft.AspNetCore.Identity;

using MongoDB.Bson.Serialization;

namespace Incendia.Identity.Mongo;

/// <summary>
/// Configures MongoDB class maps for ASP.NET Identity entities.
/// </summary>
public static class IdentityMongoConfig
{
  /// <summary>
  /// Registers class maps for user-related Identity types (logins, tokens, passkeys, claims).
  /// </summary>
  public static void ConfigureMongoUser()
  {
    if (!BsonClassMap.IsClassMapRegistered(typeof(IdentityUserLogin<string>)))
    {
      BsonClassMap.RegisterClassMap<IdentityUserLogin<string>>(cm =>
      {
        cm.AutoMap();
        cm.UnmapMember(c => c.UserId);
      });
    }

    if (!BsonClassMap.IsClassMapRegistered(typeof(IdentityUserToken<string>)))
    {
      BsonClassMap.RegisterClassMap<IdentityUserToken<string>>(cm =>
      {
        cm.AutoMap();
        cm.UnmapMember(c => c.UserId);
      });
    }

#if NET10_0_OR_GREATER
    if (!BsonClassMap.IsClassMapRegistered(typeof(IdentityUserPasskey<string>)))
    {
      BsonClassMap.RegisterClassMap<IdentityUserPasskey<string>>(cm =>
      {
        cm.AutoMap();
        cm.UnmapMember(c => c.UserId);
      });
    }
#endif

    if (!BsonClassMap.IsClassMapRegistered(typeof(IdentityUserClaim<string>)))
    {
      BsonClassMap.RegisterClassMap<IdentityUserClaim<string>>(cm =>
      {
        cm.AutoMap();
        cm.UnmapMember(c => c.UserId);
        cm.UnmapMember(c => c.Id);
      });
    }
  }

  /// <summary>
  /// Registers class maps for role-related Identity types (role claims).
  /// </summary>
  public static void ConfigureMongoRole()
  {
    if (!BsonClassMap.IsClassMapRegistered(typeof(IdentityRoleClaim<string>)))
    {
      BsonClassMap.RegisterClassMap<IdentityRoleClaim<string>>(cm =>
      {
        cm.AutoMap();
        cm.UnmapMember(c => c.RoleId);
        cm.UnmapMember(c => c.Id);
      });
    }
  }
}
