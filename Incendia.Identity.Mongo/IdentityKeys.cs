using System.ComponentModel;

using MongoDB.Bson;

namespace Incendia.Identity.Mongo;

/// <summary>
/// Generates identifiers for users and roles created without one, and parses identifiers from their string form.
/// </summary>
internal static class IdentityKeys
{
  /// <summary>
  /// Checks whether the identifier is not set.
  /// </summary>
  public static bool IsDefault<TKey>(TKey id)
  {
    return EqualityComparer<TKey>.Default.Equals(id, default!);
  }

  /// <summary>
  /// Converts the string form of an identifier back to the key type.
  /// </summary>
  /// <param name="id">The string form of the identifier.</param>
  /// <returns>The identifier, or the default value for <c>null</c>.</returns>
  public static TKey Parse<TKey>(string? id)
  {
    if (id == null) return default!;

    // ObjectId has no TypeConverter from string
    if (typeof(TKey) == typeof(ObjectId)) return (TKey)(object)ObjectId.Parse(id);

    return (TKey)TypeDescriptor.GetConverter(typeof(TKey)).ConvertFromInvariantString(id)!;
  }

  /// <summary>
  /// Generates a new identifier of a supported type: <see cref="Guid"/>, <see cref="ObjectId"/> or <see cref="string"/>.
  /// </summary>
  /// <exception cref="InvalidOperationException">Thrown for other key types, whose identifier must be set explicitly.</exception>
  public static TKey Generate<TKey>()
  {
    object id = typeof(TKey) == typeof(Guid) ? Guid.NewGuid()
      : typeof(TKey) == typeof(ObjectId) ? ObjectId.GenerateNewId()
      : typeof(TKey) == typeof(string) ? Guid.NewGuid().ToString()
      : throw new InvalidOperationException(
        $"Identifiers of type '{typeof(TKey).Name}' cannot be generated. Set the Id before creating the entity.");

    return (TKey)id;
  }
}
