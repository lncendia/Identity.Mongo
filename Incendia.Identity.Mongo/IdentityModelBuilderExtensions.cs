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
        e.Property(u => u.User).IsChild();
        e.Property(u => u.Roles).IsSet();
        e.Property(u => u.Claims).IsSet();
        e.Property(u => u.Logins).IsSet();
        e.Property(u => u.Tokens).IsSet();
#if NET10_0_OR_GREATER
        e.Property(u => u.Passkeys).IsTrackedSet();
#endif
      });

      // Actual user entity
      builder.Entity<TUser>(e => { e.Property(u => u.ConcurrencyStamp).IsConcurrencyToken(); });

#if NET10_0_OR_GREATER
      // Passkeys are addressed by their credential id rather than by position or by whole value: they are saved
      // without changing the concurrency stamp, so a sign-in updating the sign count must not shift or block a removal
      builder.Entity<IdentityUserPasskey<string>>(e =>
      {
        e.Property(k => k.CredentialId).IsIdentifier();
        e.Property(k => k.Data).IsChild();
      });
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
        e.Property(r => r.Role).IsChild();
        e.Property(u => u.Claims).IsSet();
      });

      // Actual role entity
      builder.Entity<TRole>(e => { e.Property(r => r.ConcurrencyStamp).IsConcurrencyToken(); });

      return builder;
    }
  }
}
