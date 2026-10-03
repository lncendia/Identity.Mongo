using System.Security.Claims;

using Incendia.Identity.Mongo.Model;
using Incendia.MongoTracker.Exceptions;
using Incendia.MongoTracker.Tracker;

using Microsoft.AspNetCore.Identity;

using MongoDB.Driver;
using MongoDB.Driver.Linq;

namespace Incendia.Identity.Mongo.Stores;

/// <summary>
/// Represents a new instance of a persistence store for roles.
/// </summary>
/// <typeparam name="TRole">The type of the class representing a role.</typeparam>
/// <typeparam name="TKey">The type of the primary key for a user/role.</typeparam>
public class RoleStore<TRole, TKey> :
  MongoTracker<MongoRole<TKey, TRole>>,
  IRoleClaimStore<TRole>,
  IQueryableRoleStore<TRole>
  where TKey : IEquatable<TKey>
  where TRole : IdentityRole<TKey>
{
  #region Fields

  private readonly IdentityErrorDescriber _errorDescriber;
  protected readonly IMongoCollection<MongoRole<TKey, TRole>> Collection;
  private bool _disposed;

  #endregion

  #region IQueryableRoleStore

  /// <summary>
  /// A navigation property for the roles the store contains.
  /// </summary>
  public IQueryable<TRole> Roles => Collection.AsQueryable().Select(mr => mr.Role);

  #endregion

  #region IRoleStore

  /// <summary>
  /// Creates a new role in a store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role to create in the store.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that represents the <see cref="IdentityResult"/> of the asynchronous query.</returns>
  public async Task<IdentityResult> CreateAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    // Guid, ObjectId and string identifiers are generated like the database would; other types must be set
    if (IdentityKeys.IsDefault(role.Id)) role.Id = IdentityKeys.Generate<TKey>();

    var mongoRole = new MongoRole<TKey, TRole>
    {
      Id = role.Id,
      Role = role
    };

    Add(mongoRole);
    await SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    return IdentityResult.Success;
  }

  /// <summary>
  /// Updates a role in a store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role to update in the store.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that represents the <see cref="IdentityResult"/> of the asynchronous query.</returns>
  public async Task<IdentityResult> UpdateAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    // The role may come from elsewhere (e.g. the Roles query) and not be tracked by this store yet
    MongoRole<TKey, TRole>? mongoRole = await FindOrLoadAsync(role, cancellationToken).ConfigureAwait(false);

    // A role that no longer exists, or a stale copy of it, cannot be updated
    if (mongoRole == null || !ReferenceEquals(mongoRole.Role, role))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    role.ConcurrencyStamp = Guid.NewGuid().ToString();
    return await SaveWithConcurrencyCheckAsync(cancellationToken).ConfigureAwait(false);
  }

  /// <summary>
  /// Deletes a role from the store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role to delete from the store.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that represents the <see cref="IdentityResult"/> of the asynchronous query.</returns>
  public async Task<IdentityResult> DeleteAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    MongoRole<TKey, TRole>? mongoRole = await FindOrLoadAsync(role, cancellationToken).ConfigureAwait(false);

    // A role that no longer exists, or a stale copy of it, cannot be deleted
    if (mongoRole == null || !ReferenceEquals(mongoRole.Role, role))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    Delete(mongoRole);
    return await SaveWithConcurrencyCheckAsync(cancellationToken).ConfigureAwait(false);
  }

  /// <summary>
  /// Gets the ID for a role from the store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose ID should be returned.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the ID of the role.</returns>
  public Task<string> GetRoleIdAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    return Task.FromResult(ConvertIdToString(role.Id));
  }

  /// <summary>
  /// Gets the name of a role from the store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose name should be returned.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the name of the role.</returns>
  public Task<string?> GetRoleNameAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    return Task.FromResult(role.Name);
  }

  /// <summary>
  /// Sets the name of a role in the store as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose name should be set.</param>
  /// <param name="roleName">The name of the role.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetRoleNameAsync(TRole role, string? roleName, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    role.Name = roleName;

    return Task.CompletedTask;
  }

  /// <summary>
  /// Get a role's normalized name as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose normalized name should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the name of the role.</returns>
  public Task<string?> GetNormalizedRoleNameAsync(TRole role, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    return Task.FromResult(role.NormalizedName);
  }

  /// <summary>
  /// Set a role's normalized name as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose normalized name should be set.</param>
  /// <param name="normalizedName">The normalized name to set</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetNormalizedRoleNameAsync(TRole role, string? normalizedName,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    role.NormalizedName = normalizedName;

    return Task.CompletedTask;
  }

  /// <summary>
  /// Finds the role who has the specified ID as an asynchronous operation.
  /// </summary>
  /// <param name="id">The role ID to look for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that result of the look up.</returns>
  public async Task<TRole?> FindByIdAsync(string id, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoRole<TKey, TRole>? mongoRole = await Collection.AsQueryable()
      .FirstOrDefaultAsync(x => x.Id.Equals(ConvertIdFromString(id)), cancellationToken)
      .ConfigureAwait(false);

    return mongoRole == null ? null : Track(mongoRole).Role;
  }

  /// <summary>
  /// Finds the role who has the specified normalized name as an asynchronous operation.
  /// </summary>
  /// <param name="normalizedName">The normalized role name to look for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that result of the look up.</returns>
  public async Task<TRole?> FindByNameAsync(string normalizedName, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoRole<TKey, TRole>? mongoRole = await Collection.AsQueryable()
      .FirstOrDefaultAsync(x => x.Role.NormalizedName == normalizedName, cancellationToken)
      .ConfigureAwait(false);

    return mongoRole == null ? null : Track(mongoRole).Role;
  }

  #endregion

  #region IRoleClaimStore

  /// <summary>
  /// Get the claims associated with the specified <paramref name="role"/> as an asynchronous operation.
  /// </summary>
  /// <param name="role">The role whose claims should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the claims granted to a role.</returns>
  public async Task<IList<Claim>> GetClaimsAsync(TRole role, CancellationToken cancellationToken = default)
  {
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken).ConfigureAwait(false);

    return mongoRole.Claims.Select(e => e.ToClaim()).ToList();
  }

  /// <summary>
  /// Adds the <paramref name="claim"/> given to the specified <paramref name="role"/>.
  /// </summary>
  /// <param name="role">The role to add the claim to.</param>
  /// <param name="claim">The claim to add to the role.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task AddClaimAsync(TRole role, Claim claim, CancellationToken cancellationToken = default)
  {
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);
    ArgumentNullException.ThrowIfNull(claim);

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken).ConfigureAwait(false);

    var identityRoleClaim = new IdentityRoleClaim<string>();
    identityRoleClaim.InitializeFromClaim(claim);

    mongoRole.Claims.Add(identityRoleClaim);
  }

  /// <summary>
  /// Removes the <paramref name="claim"/> given from the specified <paramref name="role"/>.
  /// </summary>
  /// <param name="role">The role to remove the claim from.</param>
  /// <param name="claim">The claim to remove from the role.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task RemoveClaimAsync(TRole role, Claim claim, CancellationToken cancellationToken = default)
  {
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(role);
    ArgumentNullException.ThrowIfNull(claim);

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken).ConfigureAwait(false);
    mongoRole.Claims.RemoveAll(x => x.ClaimType == claim.Type && x.ClaimValue == claim.Value);
  }

  #endregion

  #region Methods

  /// <summary>
  /// Converts the provided <paramref name="id"/> to a strongly typed key object.
  /// </summary>
  /// <param name="id">The id to convert.</param>
  /// <returns>An instance of <typeparamref name="TKey"/> representing the provided <paramref name="id"/>.</returns>
  protected virtual TKey ConvertIdFromString(string? id)
  {
    return IdentityKeys.Parse<TKey>(id);
  }

  /// <summary>
  /// Converts the provided <paramref name="id"/> to its string representation.
  /// </summary>
  /// <param name="id">The id to convert.</param>
  /// <returns>An <see cref="string"/> representation of the provided <paramref name="id"/>.</returns>
  protected virtual string ConvertIdToString(TKey id)
  {
    return id.ToString() ?? string.Empty;
  }

  /// <summary>
  /// Returns the tracked <see cref="MongoRole{TKey, TRole}"/> of the specified role, loading it from the database
  /// if this store does not track it yet.
  /// </summary>
  /// <remarks>
  /// The document is tracked with its stored state. The given instance then replaces the stored role when it has the
  /// same concurrency stamp, so every change made to it, even before the store saw it, is compared with the stored
  /// state. A stale instance (another concurrency stamp) is not attached: updating or deleting it reports a
  /// concurrency failure, as the stored role changed since that instance was loaded.
  /// </remarks>
  /// <param name="role">The role instance.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The tracked document, or <c>null</c> if the role does not exist.</returns>
  protected virtual async Task<MongoRole<TKey, TRole>?> FindOrLoadAsync(TRole role, CancellationToken cancellationToken)
  {
    MongoRole<TKey, TRole>? mongoRole = FindTracked(role.Id);

    if (mongoRole == null)
    {
      mongoRole = await Collection.AsQueryable()
        .FirstOrDefaultAsync(r => r.Id.Equals(role.Id), cancellationToken)
        .ConfigureAwait(false);

      if (mongoRole == null) return null;
      mongoRole = Track(mongoRole);
    }

    if (!ReferenceEquals(mongoRole.Role, role) && mongoRole.Role.ConcurrencyStamp == role.ConcurrencyStamp)
      mongoRole.Role = role;

    return mongoRole;
  }

  /// <summary>
  /// Returns the tracked <see cref="MongoRole{TKey, TRole}"/> of the specified role, loading it if needed.
  /// </summary>
  /// <param name="role">The role instance.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The tracked document.</returns>
  /// <exception cref="InvalidOperationException">Thrown when the role does not exist.</exception>
  protected virtual async Task<MongoRole<TKey, TRole>> GetOrLoadAsync(TRole role, CancellationToken cancellationToken)
  {
    return await FindOrLoadAsync(role, cancellationToken).ConfigureAwait(false)
      ?? throw new InvalidOperationException($"Role '{ConvertIdToString(role.Id)}' does not exist.");
  }

  /// <summary>
  /// Returns the document of the role if this store already tracks it (including roles added but not saved yet).
  /// </summary>
  /// <param name="id">The identifier of the role.</param>
  /// <returns>The tracked document, or <c>null</c>.</returns>
  private MongoRole<TKey, TRole>? FindTracked(TKey id)
  {
    try
    {
      return Get(id);
    }
    catch (KeyNotFoundException)
    {
      return null;
    }
  }

  /// <summary>
  /// Saves the tracked changes, reporting a conflict with another writer as a concurrency failure.
  /// </summary>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The result of the operation.</returns>
  private async Task<IdentityResult> SaveWithConcurrencyCheckAsync(CancellationToken cancellationToken)
  {
    BulkWriteResult<MongoRole<TKey, TRole>>? result;

    try
    {
      result = await SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
    catch (MongoConcurrencyException)
    {
      // The document was changed or deleted since it was loaded: its concurrency stamp no longer matches
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    // Unacknowledged writes report no counts, so the result cannot be confirmed
    return result is { IsAcknowledged: false }
      ? IdentityResult.Failed(_errorDescriber.ConcurrencyFailure())
      : IdentityResult.Success;
  }

  /// <summary>
  /// Saves the current store.
  /// </summary>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  protected virtual Task<BulkWriteResult<MongoRole<TKey, TRole>>?> SaveChangesAsync(CancellationToken cancellationToken)
  {
    return SaveChangesAsync(Collection, cancellationToken: cancellationToken);
  }

  /// <summary>
  /// Throws if this class has been disposed.
  /// </summary>
  private void ThrowIfDisposed()
  {
    ObjectDisposedException.ThrowIf(_disposed, this);
  }

  /// <summary>
  /// Dispose the stores
  /// </summary>
  public void Dispose()
  {
    _disposed = true;
  }

  #endregion

  #region Constructors

  /// <summary>
  /// Creates a new instance of the store.
  /// </summary>
  /// <typeparam name="TRole">The type of the class representing a role.</typeparam>
  /// <typeparam name="TKey">The type of the primary key for a user/role.</typeparam>
  public RoleStore(IMongoCollection<MongoRole<TKey, TRole>> collection, IdentityErrorDescriber? describer,
    IdentityModelBuilder config) : base(config)
  {
    Collection = collection;
    _errorDescriber = describer ?? new IdentityErrorDescriber();
  }

  #endregion
}
