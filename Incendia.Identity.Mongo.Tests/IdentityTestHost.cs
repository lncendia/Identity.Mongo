using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

using MongoDB.Bson;
using MongoDB.Driver;
using MongoDB.Driver.Core.Events;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// ASP.NET Core Identity wired to the Mongo stores over a fresh database.
/// Every <see cref="RunAsync{T}"/> call uses its own DI scope, like a separate HTTP request.
/// </summary>
public sealed class IdentityTestHost<TUser, TRole> : IAsyncDisposable
  where TUser : class
  where TRole : class
{
  /// <summary>
  /// The database of this host.
  /// </summary>
  public IMongoDatabase Database { get; }

  /// <summary>
  /// The root service provider.
  /// </summary>
  public ServiceProvider Services { get; }

  /// <summary>
  /// Raw access to the stored users.
  /// </summary>
  public IMongoCollection<BsonDocument> Users => Database.GetCollection<BsonDocument>("Users");

  /// <summary>
  /// Raw access to the stored roles.
  /// </summary>
  public IMongoCollection<BsonDocument> Roles => Database.GetCollection<BsonDocument>("Roles");

  /// <summary>
  /// Write statements sent to the server since the last <see cref="TakeWrites"/>.
  /// </summary>
  private readonly List<WriteStatement> _writes = [];

  public IdentityTestHost(
    Action<MongoIdentityOptions>? configureStores = null,
    Action<IdentityModelBuilder>? configureModel = null,
    Action<IdentityOptions>? configureIdentity = null,
    Action<IServiceCollection>? configureServices = null,
    bool withRoles = true)
  {
    MongoClientSettings settings = MongoClientSettings.FromConnectionString(MongoFixture.ConnectionString);
    settings.ClusterConfigurator = cluster => cluster.Subscribe<CommandStartedEvent>(RecordWrite);
    Database = new MongoClient(settings).GetDatabase($"identity_{Guid.NewGuid():N}");

    var services = new ServiceCollection();
    services.AddLogging();
    services.AddDataProtection();
    configureServices?.Invoke(services);

    IdentityBuilder identity = services.AddIdentityCore<TUser>(options =>
    {
      options.Password.RequireDigit = false;
      options.Password.RequireLowercase = false;
      options.Password.RequireUppercase = false;
      options.Password.RequireNonAlphanumeric = false;
      options.Password.RequiredLength = 4;
      configureIdentity?.Invoke(options);
    });

    if (withRoles) identity.AddRoles<TRole>();

    identity
      .AddMongoStores(options =>
      {
        options.Database = Database;
        configureStores?.Invoke(options);
      }, configureModel)
      .AddDefaultTokenProviders();

    Services = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
  }

  /// <summary>
  /// Runs an action with the user manager of a new scope.
  /// </summary>
  public async Task<T> RunAsync<T>(Func<UserManager<TUser>, Task<T>> action)
  {
    await using AsyncServiceScope scope = Services.CreateAsyncScope();
    return await action(scope.ServiceProvider.GetRequiredService<UserManager<TUser>>());
  }

  /// <summary>
  /// Runs an action with the user manager of a new scope.
  /// </summary>
  public async Task RunAsync(Func<UserManager<TUser>, Task> action)
  {
    await using AsyncServiceScope scope = Services.CreateAsyncScope();
    await action(scope.ServiceProvider.GetRequiredService<UserManager<TUser>>());
  }

  /// <summary>
  /// Runs an action with the user and role managers of a new scope.
  /// </summary>
  public async Task<T> RunAsync<T>(Func<UserManager<TUser>, RoleManager<TRole>, Task<T>> action)
  {
    await using AsyncServiceScope scope = Services.CreateAsyncScope();
    return await action(
      scope.ServiceProvider.GetRequiredService<UserManager<TUser>>(),
      scope.ServiceProvider.GetRequiredService<RoleManager<TRole>>());
  }

  /// <summary>
  /// Runs an action with the user and role managers of a new scope.
  /// </summary>
  public async Task RunAsync(Func<UserManager<TUser>, RoleManager<TRole>, Task> action)
  {
    await using AsyncServiceScope scope = Services.CreateAsyncScope();
    await action(
      scope.ServiceProvider.GetRequiredService<UserManager<TUser>>(),
      scope.ServiceProvider.GetRequiredService<RoleManager<TRole>>());
  }

  /// <summary>
  /// Returns the write statements sent since the previous call and forgets them.
  /// </summary>
  public IReadOnlyList<WriteStatement> TakeWrites()
  {
    lock (_writes)
    {
      WriteStatement[] writes = [.. _writes];
      _writes.Clear();
      return writes;
    }
  }

  /// <summary>
  /// Records the statements of insert, update and delete commands.
  /// </summary>
  private void RecordWrite(CommandStartedEvent e)
  {
    (string array, Func<BsonDocument, WriteStatement> create)? kind = e.CommandName switch
    {
      "insert" => ("documents", d => new WriteStatement(e.Command["insert"].AsString, "insert", d, null, null)),
      "update" => ("updates", d => new WriteStatement(e.Command["update"].AsString, "update",
        d["q"].AsBsonDocument, d["u"].AsBsonDocument, d.GetValue("arrayFilters", null)?.AsBsonArray)),
      "delete" => ("deletes", d => new WriteStatement(e.Command["delete"].AsString, "delete", d["q"].AsBsonDocument, null, null)),
      _ => null
    };

    if (kind == null) return;

    lock (_writes)
    {
      foreach (BsonValue statement in e.Command[kind.Value.array].AsBsonArray)
        _writes.Add(kind.Value.create(statement.AsBsonDocument.DeepClone().AsBsonDocument));
    }
  }

  public async ValueTask DisposeAsync()
  {
    await Services.DisposeAsync();
    await Database.Client.DropDatabaseAsync(Database.DatabaseNamespace.DatabaseName);
  }
}

/// <summary>
/// A single insert, update or delete statement sent to the server.
/// </summary>
/// <param name="Collection">The collection written to.</param>
/// <param name="Kind">insert, update or delete.</param>
/// <param name="Filter">The filter of an update or delete, the document of an insert.</param>
/// <param name="Update">The update document.</param>
/// <param name="ArrayFilters">The array filters of an update.</param>
public sealed record WriteStatement(
  string Collection,
  string Kind,
  BsonDocument Filter,
  BsonDocument? Update,
  BsonArray? ArrayFilters)
{
  /// <summary>
  /// Fields whose values are random (identifiers and stamps) and are replaced with "*" in <see cref="ToString"/>.
  /// </summary>
  private static readonly HashSet<string> RandomFields =
  [
    "_id", "User.ConcurrencyStamp", "User.SecurityStamp", "Role.ConcurrencyStamp"
  ];

  /// <summary>
  /// The update with random values masked, as relaxed JSON.
  /// </summary>
  public string UpdateJson => Update == null ? "" : Mask(Update).ToJson(Settings);

  /// <summary>
  /// The filter with random values masked, as relaxed JSON.
  /// </summary>
  public string FilterJson => Mask(Filter).ToJson(Settings);

  private static readonly MongoDB.Bson.IO.JsonWriterSettings Settings =
    new() { OutputMode = MongoDB.Bson.IO.JsonOutputMode.RelaxedExtendedJson };

  /// <summary>
  /// Replaces random values at the top level and inside update operators.
  /// </summary>
  private static BsonDocument Mask(BsonDocument document)
  {
    var masked = new BsonDocument();
    foreach (BsonElement element in document)
    {
      BsonValue value = element.Value;
      if (RandomFields.Contains(element.Name)) value = "*";
      else if (element.Name.StartsWith('$') && value is BsonDocument fields) value = Mask(fields);
      masked.Add(element.Name, value);
    }

    return masked;
  }

  public override string ToString()
  {
    return $"{Kind} {Collection}: {FilterJson} {UpdateJson}";
  }
}

/// <summary>
/// Shortcuts for the default Identity types.
/// </summary>
public static class TestHost
{
  public static IdentityTestHost<IdentityUser, IdentityRole> Create(
    Action<MongoIdentityOptions>? configureStores = null,
    Action<IdentityOptions>? configureIdentity = null)
  {
    return new IdentityTestHost<IdentityUser, IdentityRole>(configureStores, configureIdentity: configureIdentity);
  }

  /// <summary>
  /// Asserts that an Identity operation succeeded, showing its errors otherwise.
  /// </summary>
  public static void AssertSucceeded(this IdentityResult result)
  {
    Assert.That(result.Succeeded, Is.True, string.Join("; ", result.Errors.Select(e => $"{e.Code}: {e.Description}")));
  }

  /// <summary>
  /// Asserts that an Identity operation failed with the given error code.
  /// </summary>
  public static void AssertFailedWith(this IdentityResult result, string code)
  {
    Assert.That(result.Errors.Select(e => e.Code), Does.Contain(code), $"Succeeded: {result.Succeeded}");
  }

  /// <summary>
  /// Creates a user with the given name and returns its id.
  /// </summary>
  public static Task<string> CreateUserAsync(this IdentityTestHost<IdentityUser, IdentityRole> host, string name,
    string? email = null, string? password = null)
  {
    return host.RunAsync(async users =>
    {
      var user = new IdentityUser(name) { Email = email };
      IdentityResult result =
        password == null ? await users.CreateAsync(user) : await users.CreateAsync(user, password);
      result.AssertSucceeded();
      return user.Id;
    });
  }

  /// <summary>
  /// Loads a user by id in a new scope.
  /// </summary>
  public static Task<IdentityUser> LoadUserAsync(this IdentityTestHost<IdentityUser, IdentityRole> host, string id)
  {
    return host.RunAsync(async users => (await users.FindByIdAsync(id))!);
  }
}

