using System.ComponentModel;
using System.Security.Claims;

using Incendia.Identity.Mongo.Model;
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

    role.ConcurrencyStamp = Guid.NewGuid().ToString();
    BulkWriteResult<MongoRole<TKey, TRole>>? result = await SaveChangesAsync(cancellationToken).ConfigureAwait(false);

    if (result != null && (!result.IsAcknowledged || result.ModifiedCount == 0))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    return IdentityResult.Success;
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

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken);
    Delete(mongoRole);

    BulkWriteResult<MongoRole<TKey, TRole>>? result = await SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    if (result != null && (!result.IsAcknowledged || result.DeletedCount == 0))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    return IdentityResult.Success;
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
      .FirstOrDefaultAsync(x => x.Role.NormalizedName == normalizedName, cancellationToken);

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

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken);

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

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken);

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

    MongoRole<TKey, TRole> mongoRole = await GetOrLoadAsync(role, cancellationToken);
    mongoRole.Claims.RemoveAll(x => x.ClaimType == claim.Type && x.ClaimValue == claim.Value);
  }

  #endregion

  #region Methods

  /// <summary>
  /// Converts the provided <paramref name="id"/> to a strongly typed key object.
  /// </summary>
  /// <param name="id">The id to convert.</param>
  /// <returns>An instance of <typeparamref name="TKey"/> representing the provided <paramref name="id"/>.</returns>
  protected virtual TKey ConvertIdFromString(string id)
  {
    return (TKey)TypeDescriptor.GetConverter(typeof(TKey)).ConvertFromInvariantString(id)!;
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
  /// Returns a tracked <see cref="MongoRole{TKey, TUser}"/> instance for the specified role.
  /// If the role is not yet tracked, it is loaded from the database and attached to the tracker.
  /// </summary>
  /// <param name="role">
  /// The role instance that was previously loaded and should be treated as the original entity
  /// for concurrency tracking purposes.
  /// </param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>A tracked <see cref="MongoRole{TKey, TUser}"/> corresponding to the specified role.</returns>
  protected virtual async Task<MongoRole<TKey, TRole>> GetOrLoadAsync(
    TRole role, CancellationToken cancellationToken)
  {
    try
    {
      return Get(role.Id);
    }
    catch (KeyNotFoundException)
    {
      MongoRole<TKey, TRole> mongoRole = await Collection.AsQueryable()
        .FirstAsync(u => u.Id.Equals(role.Id), cancellationToken: cancellationToken)
        .ConfigureAwait(false);

      // HACK:
      // Replace the role instance loaded from MongoDB with the instance that was
      // previously loaded and passed as an argument.
      //
      // This ensures that the tracker treats the previously loaded role as the
      // original entity, so the concurrency stamp used during save operations
      // corresponds to the original version rather than the freshly queried one.
      mongoRole.Role = role;

      return Track(mongoRole);
    }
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
