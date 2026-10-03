using System.Reflection;

using Incendia.Identity.Mongo.Indexes;
using Incendia.Identity.Mongo.Model;
using Incendia.Identity.Mongo.Stores;

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

using MongoDB.Driver;

namespace Incendia.Identity.Mongo;

/// <summary>
/// IdentityBuilder extensions for MongoDB stores.
/// </summary>
public static class IdentityMongoBuilderExtensions
{
  #region Fields

  private static readonly MethodInfo _getCollectionMethod = typeof(IMongoDatabase)
    .GetMethods(BindingFlags.Public | BindingFlags.Instance)
    .First(m =>
      m is { Name: nameof(IMongoDatabase.GetCollection), IsGenericMethod: true } &&
      m.GetParameters().Length == 2);

  private static readonly MethodInfo _configureUsersMethod = typeof(IdentityModelBuilderExtensions)
    .GetMethod(nameof(IdentityModelBuilderExtensions.ConfigureUsers))!;

  private static readonly MethodInfo _configureRolesMethod = typeof(IdentityModelBuilderExtensions)
    .GetMethod(nameof(IdentityModelBuilderExtensions.ConfigureRoles))!;

  #endregion

  #region Methods

  /// <summary>
  /// Registers MongoDB-based Identity stores (users + optional roles).
  /// </summary>
  /// <param name="builder">The IdentityBuilder to extend.</param>
  /// <param name="configureOptions">Configuration callback for Mongo identity options.</param>
  /// <param name="configureModel">Optional model customization (indexes, mappings, etc.).</param>
  /// <returns>The same IdentityBuilder instance (for fluent chaining).</returns>
  /// <exception cref="ArgumentNullException"/>
  /// <exception cref="InvalidOperationException"/>
  public static IdentityBuilder AddMongoStores(
    this IdentityBuilder builder,
    Action<MongoIdentityOptions> configureOptions,
    Action<IdentityModelBuilder>? configureModel = null)
  {
    ArgumentNullException.ThrowIfNull(builder);
    ArgumentNullException.ThrowIfNull(configureOptions);

    var options = new MongoIdentityOptions();
    configureOptions(options);

    ArgumentNullException.ThrowIfNull(
      options.Database,
      $"{nameof(MongoIdentityOptions)}.{nameof(MongoIdentityOptions.Database)} must be set.");

    RegisterStores(builder.Services, builder.UserType, builder.RoleType, options, configureModel);
    return builder;
  }

  /// <summary>
  /// Registers user and role stores.
  /// </summary>
  /// <param name="services">The service collection.</param>
  /// <param name="userType">The user entity type.</param>
  /// <param name="roleType">The role entity type, if any.</param>
  /// <param name="options">Mongo identity options.</param>
  /// <param name="configureModel">Optional model customization.</param>
  /// <exception cref="InvalidOperationException"/>
  private static void RegisterStores(
    IServiceCollection services,
    Type userType,
    Type? roleType,
    MongoIdentityOptions options,
    Action<IdentityModelBuilder>? configureModel = null)
  {
    // A model builder registered by the application is used by the stores, so the Identity configuration is added
    // to it rather than to a separate instance
    IdentityModelBuilder modelBuilder = services
      .LastOrDefault(d => d.ServiceType == typeof(IdentityModelBuilder))?
      .ImplementationInstance as IdentityModelBuilder ?? new IdentityModelBuilder();
    services.TryAddSingleton(modelBuilder);

    Type keyType = GetKeyTypeOrThrow(userType);
    Type? roleKeyType = roleType is null ? null : GetKeyTypeOrThrow(roleType, typeof(IdentityRole<>));
    if (roleKeyType != null && keyType != roleKeyType)
    {
      throw new InvalidOperationException("User and Role must use the same primary key type.");
    }

    // Class maps must be registered before the collections resolve their serializers
    IdentityMongoConfig.ConfigureMongoUser();
    if (roleType is not null) IdentityMongoConfig.ConfigureMongoRole();

    Type mongoUserType = typeof(MongoUser<,>).MakeGenericType(keyType, userType);
    Type usersCollectionType = TryRegisterCollection(services, options.Database!, options.UsersCollection, mongoUserType);
    _configureUsersMethod.MakeGenericMethod(keyType, userType).Invoke(null, [modelBuilder]);

    if (options.CreateIndexes)
      AddHostedService(services, typeof(UserIndexInitializer<,>).MakeGenericType(keyType, userType));

    if (roleType is null)
    {
      configureModel?.Invoke(modelBuilder);
      RegisterUserOnlyStore(services, userType, keyType, usersCollectionType);
      return;
    }

    Type mongoRoleType = typeof(MongoRole<,>).MakeGenericType(keyType, roleType);
    Type rolesCollectionType = TryRegisterCollection(services, options.Database!, options.RolesCollection, mongoRoleType);
    _configureRolesMethod.MakeGenericMethod(keyType, roleType).Invoke(null, [modelBuilder]);

    if (options.CreateIndexes)
      AddHostedService(services, typeof(RoleIndexInitializer<,>).MakeGenericType(keyType, roleType));

    configureModel?.Invoke(modelBuilder);
    RegisterUserAndRoleStores(services, userType, roleType, keyType, usersCollectionType, rolesCollectionType);
  }

  /// <summary>
  /// Registers a hosted service once.
  /// </summary>
  /// <param name="services">The service collection.</param>
  /// <param name="implementationType">The hosted service type.</param>
  private static void AddHostedService(IServiceCollection services, Type implementationType)
  {
    services.TryAddEnumerable(ServiceDescriptor.Singleton(typeof(IHostedService), implementationType));
  }

  /// <summary>
  /// Gets the primary key type of Identity entity.
  /// </summary>
  /// <param name="entityType">The entity type to inspect.</param>
  /// <param name="expectedBase">The expected generic Identity base type.</param>
  /// <returns>The primary key type.</returns>
  /// <exception cref="InvalidOperationException"/>
  private static Type GetKeyTypeOrThrow(Type entityType, Type? expectedBase = null)
  {
    expectedBase ??= typeof(IdentityUser<>);

    Type baseType = FindGenericBaseType(entityType, expectedBase)
      ?? throw new InvalidOperationException($"Type '{entityType.Name}' must derive from {expectedBase.Name}<TKey>.");

    return baseType.GenericTypeArguments[0];
  }

  /// <summary>
  /// Registers MongoDB collection for the given entity type.
  /// </summary>
  /// <param name="services">The service collection.</param>
  /// <param name="database">The Mongo database.</param>
  /// <param name="collectionName">The collection name.</param>
  /// <param name="entityType">The entity type.</param>
  /// <returns>The resolved MongoDB collection.</returns>
  private static Type TryRegisterCollection(IServiceCollection services,IMongoDatabase database, string collectionName, Type entityType)
  {
    Type collectionInterface = typeof(IMongoCollection<>).MakeGenericType(entityType);
    object collection = _getCollectionMethod.MakeGenericMethod(entityType).Invoke(database, [collectionName, null])!;
    services.TryAddSingleton(collectionInterface, _ => collection);
    return collectionInterface;
  }

  /// <summary>
  /// Registers a user-only store implementation.
  /// </summary>
  /// <param name="services">The service collection.</param>
  /// <param name="userType">The user entity type.</param>
  /// <param name="keyType">The primary key type.</param>
  /// <param name="usersCollectionType">Type of user Mongo collection.</param>
  private static void RegisterUserOnlyStore(IServiceCollection services, Type userType, Type keyType, Type usersCollectionType)
  {
    Type storeType = typeof(UserOnlyStore<,>).MakeGenericType(userType, keyType);

    services.TryAddScoped(
      typeof(IUserStore<>).MakeGenericType(userType),
      sp => Activator.CreateInstance(
        storeType,
        sp.GetRequiredService(usersCollectionType),
        sp.GetRequiredService<IdentityErrorDescriber>(),
        sp.GetRequiredService<IdentityModelBuilder>())!);
  }

  /// <summary>
  /// Registers user and role store implementations.
  /// </summary>
  /// <param name="services">The service collection.</param>
  /// <param name="userType">The user entity type.</param>
  /// <param name="roleType">The role entity type.</param>
  /// <param name="keyType">The primary key type.</param>
  /// <param name="usersCollectionType">Type of user Mongo collection.</param>
  /// <param name="rolesCollectionType">Type of role Mongo collection.</param>
  private static void RegisterUserAndRoleStores(IServiceCollection services, Type userType, Type roleType, Type keyType,
    Type usersCollectionType, Type rolesCollectionType)
  {
    Type userStoreType = typeof(UserStore<,,>).MakeGenericType(userType, roleType, keyType);
    Type roleStoreType = typeof(RoleStore<,>).MakeGenericType(roleType, keyType);

    services.TryAddScoped(
      typeof(IUserStore<>).MakeGenericType(userType),
      sp => Activator.CreateInstance(
        userStoreType,
        sp.GetRequiredService(usersCollectionType),
        sp.GetRequiredService(rolesCollectionType),
        sp.GetRequiredService<IdentityErrorDescriber>(),
        sp.GetRequiredService<IdentityModelBuilder>())!);

    services.TryAddScoped(
      typeof(IRoleStore<>).MakeGenericType(roleType),
      sp => Activator.CreateInstance(
        roleStoreType,
        sp.GetRequiredService(rolesCollectionType),
        sp.GetRequiredService<IdentityErrorDescriber>(),
        sp.GetRequiredService<IdentityModelBuilder>())!);
  }

  /// <summary>
  /// Finds a generic base type in the inheritance hierarchy.
  /// </summary>
  /// <param name="typeToCheck">The type to inspect.</param>
  /// <param name="genericBaseDefinition">The generic base type definition.</param>
  /// <returns>The matching base type, or <c>null</c> if not found.</returns>
  private static Type? FindGenericBaseType(Type typeToCheck, Type genericBaseDefinition)
  {
    Type? current = typeToCheck;

    while (current is not null)
    {
      if (current.IsGenericType &&
          current.GetGenericTypeDefinition() == genericBaseDefinition)
      {
        return current;
      }

      current = current.BaseType;
    }

    return null;
  }

  #endregion
}
