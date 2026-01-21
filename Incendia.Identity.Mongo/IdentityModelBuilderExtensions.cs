using Incendia.Identity.Mongo.Model;
using Incendia.MongoTracker.Builders;

using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo;

public class IdentityModelBuilder : ModelBuilder;

/// <summary>
/// ModelBuilder extensions for MongoDB Identity entities.
/// </summary>
internal static class IdentityModelBuilderExtensions
{
  extension(IdentityModelBuilder builder)
  {
    /// <summary>
    /// Configures user-related MongoDB mappings.
    /// </summary>
    /// <typeparam name="TKey">The user key type.</typeparam>
    /// <typeparam name="TUser">The user entity type.</typeparam>
    /// <returns>The same <see cref="ModelBuilder"/> instance.</returns>
    public IdentityModelBuilder ConfigureUsers<TKey, TUser>()
      where TKey : IEquatable<TKey>
      where TUser : IdentityUser<TKey>
    {
      // Mongo wrapper for user
      builder.Entity<MongoUser<TKey, TUser>>(e =>
      {
        e.Property(u => u.Id).IsIdentifier();
        e.Property(u => u.User).IsTrackedObject();
        e.Property(u => u.Roles).IsCollection();
        e.Property(u => u.Claims).IsCollection();
        e.Property(u => u.Logins).IsCollection();
        e.Property(u => u.Tokens).IsCollection();
#if NET10_0
        e.Property(u => u.Passkeys).IsTrackedObjectCollection();
#endif
      });

      // Actual user entity
      builder.Entity<TUser>(e => { e.Property(u => u.ConcurrencyStamp).IsConcurrencyToken(); });

#if NET10_0
      // Passkey support (if used)
      builder.Entity<IdentityUserPasskey<string>>(e => { e.Property(k => k.Data).IsTrackedObject(); });
#endif

      return builder;
    }

    /// <summary>
    /// Configures role-related MongoDB mappings.
    /// </summary>
    /// <typeparam name="TKey">The role key type.</typeparam>
    /// <typeparam name="TRole">The role entity type.</typeparam>
    /// <returns>The same <see cref="ModelBuilder"/> instance.</returns>
    public IdentityModelBuilder ConfigureRoles<TKey, TRole>()
      where TKey : IEquatable<TKey>
      where TRole : IdentityRole<TKey>
    {
      // Mongo wrapper for role
      builder.Entity<MongoRole<TKey, TRole>>(e =>
      {
        e.Property(r => r.Id).IsIdentifier();
        e.Property(r => r.Role).IsTrackedObject();
      });

      // Actual role entity
      builder.Entity<TRole>(e => { e.Property(r => r.ConcurrencyStamp).IsConcurrencyToken(); });

      return builder;
    }
  }
}
