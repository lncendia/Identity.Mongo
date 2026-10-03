using MongoDB.Bson;
using MongoDB.Bson.Serialization;
using MongoDB.Bson.Serialization.Serializers;

using Testcontainers.MongoDb;

namespace Incendia.Identity.Mongo.Tests;

/// <summary>
/// Starts MongoDB in Docker once for all tests.
/// </summary>
[SetUpFixture]
public class MongoFixture
{
  private static MongoDbContainer? _container;

  /// <summary>
  /// Connection string of the running MongoDB server.
  /// </summary>
  public static string ConnectionString =>
    _container?.GetConnectionString() ?? throw new InvalidOperationException("MongoDB is not started.");

  [OneTimeSetUp]
  public async Task StartAsync()
  {
    // Guid keys are stored as standard UUIDs, as applications usually configure
    BsonSerializer.TryRegisterSerializer(new GuidSerializer(GuidRepresentation.Standard));

    _container = new MongoDbBuilder("mongo:8.3.11").Build();
    await _container.StartAsync();
  }

  [OneTimeTearDown]
  public async Task StopAsync()
  {
    if (_container != null) await _container.DisposeAsync();
  }
}
