using Incendia.Identity.Mongo.Model;

using Microsoft.AspNetCore.Identity;

using MongoDB.Driver;
using MongoDB.Driver.Linq;

namespace Incendia.Identity.Mongo.Stores;

/// <summary>
/// Represents a new instance of a persistence store for the specified user and role types.
/// </summary>
/// <typeparam name="TUser">The type representing a user.</typeparam>
/// <typeparam name="TRole">The type representing a role.</typeparam>
/// <typeparam name="TKey">The type of the primary key for a user/role.</typeparam>
public class UserStore<TUser, TRole, TKey> :
  UserOnlyStore<TUser, TKey>,
  IUserRoleStore<TUser>
  where TKey : IEquatable<TKey>
  where TUser : IdentityUser<TKey>
  where TRole : IdentityRole<TKey>
{
  #region Fields

  private readonly IMongoCollection<MongoRole<TKey, TRole>> _roleCollection;

  #endregion

  #region IUserRoleStore

  /// <summary>
  /// Adds the given <paramref name="normalizedRoleName"/> to the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to add the role to.</param>
  /// <param name="normalizedRoleName">The role to add.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task AddToRoleAsync(TUser user, string normalizedRoleName, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    if (string.IsNullOrWhiteSpace(normalizedRoleName)) throw new ArgumentNullException(nameof(normalizedRoleName));

    TRole? roleEntity = await FindRoleAsync(normalizedRoleName, cancellationToken).ConfigureAwait(false);
    if (roleEntity == null)
    {
      throw new InvalidOperationException(string.Format(System.Globalization.CultureInfo.CurrentCulture,
        "Role {0} does not exist.", normalizedRoleName));
    }

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    mongoUser.Roles.Add(ConvertIdToString(roleEntity.Id));
  }

  /// <summary>
  /// Removes the given <paramref name="normalizedRoleName"/> from the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to remove the role from.</param>
  /// <param name="normalizedRoleName">The role to remove.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task RemoveFromRoleAsync(TUser user, string normalizedRoleName,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    if (string.IsNullOrWhiteSpace(normalizedRoleName)) throw new ArgumentNullException(nameof(normalizedRoleName));

    TRole? roleEntity = await FindRoleAsync(normalizedRoleName, cancellationToken).ConfigureAwait(false);
    if (roleEntity != null)
    {
      MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
      mongoUser.Roles.Remove(ConvertIdToString(roleEntity.Id));
    }
  }

  /// <summary>
  /// Retrieves all users in the specified role.
  /// </summary>
  /// <param name="normalizedRoleName">The role whose users should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> contains a list of users, if any, that are in the specified role.
  /// </returns>
  public async Task<IList<TUser>> GetUsersInRoleAsync(string normalizedRoleName,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    if (string.IsNullOrEmpty(normalizedRoleName)) throw new ArgumentNullException(nameof(normalizedRoleName));

    TRole? role = await FindRoleAsync(normalizedRoleName, cancellationToken).ConfigureAwait(false);
    if (role == null) return new List<TUser>();

    List<MongoUser<TKey, TUser>> users = await UserCollection.AsQueryable()
      .Where(u => u.Roles.Contains(ConvertIdToString(role.Id)))
      .ToListAsync(cancellationToken)
      .ConfigureAwait(false);

    return users.Select(Track).Select(u => u.User).ToList();
  }

  /// <summary>
  /// Retrieves the roles the specified <paramref name="user"/> is a member of.
  /// </summary>
  /// <param name="user">The user whose roles should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the roles the user is a member of.</returns>
  public async Task<IList<string>> GetRolesAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    IEnumerable<TKey> userRoles = mongoUser.Roles.Select(ConvertIdFromString);

    return (await _roleCollection.AsQueryable()
      .Where(r => userRoles.Contains(r.Id))
      .Select(r => r.Role.Name)
      .Where(n => n != null)
      .ToListAsync(cancellationToken)
      .ConfigureAwait(false))!;
  }

  /// <summary>
  /// Returns a flag indicating if the specified user is a member of the give <paramref name="normalizedRoleName"/>.
  /// </summary>
  /// <param name="user">The user whose role membership should be checked.</param>
  /// <param name="normalizedRoleName">The role to check membership of</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> containing a flag indicating if the specified user is a member of the given group. If the
  /// user is a member of the group the returned value with be true, otherwise it will be false.</returns>
  public async Task<bool> IsInRoleAsync(TUser user, string normalizedRoleName,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    TRole? role = await FindRoleAsync(normalizedRoleName, cancellationToken).ConfigureAwait(false);

    return role != null && mongoUser.Roles.Contains(ConvertIdToString(role.Id));
  }

  #endregion

  #region Methods

  /// <summary>
  /// Return a role with the normalized name if it exists.
  /// </summary>
  /// <param name="normalizedRoleName">The normalized role name.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The role if it exists.</returns>
  private async Task<TRole?> FindRoleAsync(string normalizedRoleName, CancellationToken cancellationToken = default)
  {
    return await _roleCollection.AsQueryable()
      .Select(r => r.Role)
      .FirstOrDefaultAsync(x => x.NormalizedName == normalizedRoleName, cancellationToken)
      .ConfigureAwait(false);
  }

  #endregion

  #region Constructors

  /// <summary>
  /// Creates a new instance of the store.
  /// </summary>
  /// <param name="userCollection">The user mongo collection.</param>
  /// <param name="roleCollection">The user role collection.</param>
  /// <param name="describer">The <see cref="IdentityErrorDescriber"/> used to describe store errors.</param>
  /// <param name="config">The model configuration.</param>
  public UserStore(IMongoCollection<MongoUser<TKey, TUser>> userCollection,
    IMongoCollection<MongoRole<TKey, TRole>> roleCollection, IdentityErrorDescriber? describer, IdentityModelBuilder config) :
    base(userCollection, describer, config)
  {
    _roleCollection = roleCollection;
  }

  #endregion
}
