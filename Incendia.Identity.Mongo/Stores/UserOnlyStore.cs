using System.Security.Claims;

using Incendia.Identity.Mongo.Model;
using Incendia.MongoTracker.Exceptions;
using Incendia.MongoTracker.Tracker;

using Microsoft.AspNetCore.Identity;

using MongoDB.Driver;
using MongoDB.Driver.Linq;

namespace Incendia.Identity.Mongo.Stores;

/// <summary>
/// Represents a new instance of a persistence store for the specified user.
/// </summary>
/// <typeparam name="TUser">The type representing a user.</typeparam>
/// <typeparam name="TKey">The type of the primary key for a user.</typeparam>
public class UserOnlyStore<TUser, TKey> :
  MongoTracker<MongoUser<TKey, TUser>>,
  IUserClaimStore<TUser>,
  IUserLoginStore<TUser>,
  IUserPasswordStore<TUser>,
  IUserSecurityStampStore<TUser>,
  IUserEmailStore<TUser>,
  IUserPhoneNumberStore<TUser>,
  IQueryableUserStore<TUser>,
  IUserTwoFactorStore<TUser>,
  IUserLockoutStore<TUser>,
  IUserAuthenticatorKeyStore<TUser>,
  IUserAuthenticationTokenStore<TUser>,
  IUserTwoFactorRecoveryCodeStore<TUser>
#if NET10_0_OR_GREATER
  , IUserPasskeyStore<TUser>
#endif
  where TKey : IEquatable<TKey>
  where TUser : IdentityUser<TKey>
{
  #region Fields

  private readonly IdentityErrorDescriber _errorDescriber;
  protected readonly IMongoCollection<MongoUser<TKey, TUser>> UserCollection;

  private const string InternalLoginProvider = "[AspNetUserStore]";
  private const string AuthenticatorKeyTokenName = "AuthenticatorKey";
  private const string RecoveryCodeTokenName = "RecoveryCodes";

  private bool _disposed;

  #endregion

  #region IUserStore

  /// <summary>
  /// Creates the specified <paramref name="user"/> in the user store.
  /// </summary>
  /// <param name="user">The user to create.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the <see cref="IdentityResult"/> of the creation operation.</returns>
  public async Task<IdentityResult> CreateAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    // Guid, ObjectId and string identifiers are generated like the database would; other types must be set
    if (IdentityKeys.IsDefault(user.Id)) user.Id = IdentityKeys.Generate<TKey>();

    var mongoUser = new MongoUser<TKey, TUser>
    {
      Id = user.Id,
      User = user
    };

    Add(mongoUser);
    await SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    return IdentityResult.Success;
  }

  /// <summary>
  /// Deletes the specified <paramref name="user"/> from the user store.
  /// </summary>
  /// <param name="user">The user to delete.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the <see cref="IdentityResult"/> of the update operation.</returns>
  public async Task<IdentityResult> DeleteAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser>? mongoUser = await FindOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    // A user that no longer exists, or a stale copy of it, cannot be deleted
    if (mongoUser == null || !ReferenceEquals(mongoUser.User, user))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    Delete(mongoUser);
    return await SaveWithConcurrencyCheckAsync(cancellationToken).ConfigureAwait(false);
  }

  /// <summary>
  /// Finds and returns a user, if any, who has the specified <paramref name="userId"/>.
  /// </summary>
  /// <param name="userId">The user ID to search for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> that represents the asynchronous operation, containing the user matching the specified <paramref name="userId"/> if it exists.
  /// </returns>
  public async Task<TUser?> FindByIdAsync(string userId, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoUser<TKey, TUser> mongoUser = await UserCollection.AsQueryable()
      .FirstOrDefaultAsync(x => x.Id.Equals(ConvertIdFromString(userId)), cancellationToken)
      .ConfigureAwait(false);

    return mongoUser == null ? null : Track(mongoUser).User;
  }

  /// <summary>
  /// Finds and returns a user, if any, who has the specified normalized username.
  /// </summary>
  /// <param name="normalizedUserName">The normalized username to search for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> that represents the asynchronous operation, containing the user matching the specified <paramref name="normalizedUserName"/> if it exists.
  /// </returns>
  public async Task<TUser?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoUser<TKey, TUser> mongoUser = await UserCollection.AsQueryable()
      .FirstOrDefaultAsync(x => x.User.NormalizedUserName == normalizedUserName, cancellationToken)
      .ConfigureAwait(false);

    return mongoUser == null ? null : Track(mongoUser).User;
  }

  /// <summary>
  /// Updates the specified <paramref name="user"/> in the user store.
  /// </summary>
  /// <param name="user">The user to update.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the <see cref="IdentityResult"/> of the update operation.</returns>
  public async Task<IdentityResult> UpdateAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    // The user may come from elsewhere (e.g. the Users query) and not be tracked by this store yet
    MongoUser<TKey, TUser>? mongoUser = await FindOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    // A user that no longer exists, or a stale copy of it, cannot be updated
    if (mongoUser == null || !ReferenceEquals(mongoUser.User, user))
    {
      return IdentityResult.Failed(_errorDescriber.ConcurrencyFailure());
    }

    user.ConcurrencyStamp = Guid.NewGuid().ToString();
    return await SaveWithConcurrencyCheckAsync(cancellationToken).ConfigureAwait(false);
  }

  /// <summary>
  /// Gets the normalized username for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose normalized name should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the normalized username for the specified <paramref name="user"/>.</returns>
  public Task<string?> GetNormalizedUserNameAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.NormalizedUserName);
  }

  /// <summary>
  /// Gets the user identifier for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose identifier should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the identifier for the specified <paramref name="user"/>.</returns>
  public Task<string> GetUserIdAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(ConvertIdToString(user.Id));
  }

  /// <summary>
  /// Gets the username for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose name should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the name for the specified <paramref name="user"/>.</returns>
  public Task<string?> GetUserNameAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.UserName);
  }

  /// <summary>
  /// Sets the given normalized name for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose name should be set.</param>
  /// <param name="normalizedName">The normalized name to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetNormalizedUserNameAsync(TUser user, string? normalizedName,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.NormalizedUserName = normalizedName;

    return Task.CompletedTask;
  }

  /// <summary>
  /// Sets the given <paramref name="userName" /> for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose name should be set.</param>
  /// <param name="userName">The username to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetUserNameAsync(TUser user, string? userName, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.UserName = userName;

    return Task.CompletedTask;
  }

  #endregion

  #region IQueryableUserStore

  public IQueryable<TUser> Users => UserCollection.AsQueryable().Select(u => u.User);

  #endregion

  #region IUserAuthenticationTokenStore

  /// <summary>
  /// Sets the token value for a particular user.
  /// </summary>
  /// <param name="user">The user.</param>
  /// <param name="loginProvider">The authentication provider for the token.</param>
  /// <param name="name">The name of the token.</param>
  /// <param name="value">The value of the token.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task SetTokenAsync(TUser user, string loginProvider, string name, string? value,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    // Tokens are tracked as a set of values, where an element changed in place is not detected,
    // so a changed token is stored as a new element replacing the old one
    var token = new IdentityUserToken<string>
    {
      UserId = ConvertIdToString(user.Id),
      LoginProvider = loginProvider,
      Name = name,
      Value = value
    };

    int index = mongoUser.Tokens.FindIndex(x => x.LoginProvider == loginProvider && x.Name == name);
    if (index < 0) mongoUser.Tokens.Add(token);
    else mongoUser.Tokens[index] = token;
  }

  /// <summary>
  /// Deletes a token for a user.
  /// </summary>
  /// <param name="user">The user.</param>
  /// <param name="loginProvider">The authentication provider for the token.</param>
  /// <param name="name">The name of the token.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task RemoveTokenAsync(TUser user, string loginProvider, string name,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    IdentityUserToken<string>? entry = await FindTokenAsync(user, loginProvider, name, cancellationToken).ConfigureAwait(false);
    if (entry == null) return;

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    mongoUser.Tokens.RemoveAll(x => x.LoginProvider == entry.LoginProvider && x.Name == entry.Name);
  }

  /// <summary>
  /// Returns the token value.
  /// </summary>
  /// <param name="user">The user.</param>
  /// <param name="loginProvider">The authentication provider for the token.</param>
  /// <param name="name">The name of the token.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task<string?> GetTokenAsync(TUser user, string loginProvider, string name,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    IdentityUserToken<string>? token = await FindTokenAsync(user, loginProvider, name, cancellationToken).ConfigureAwait(false);
    return token?.Value;
  }

  #endregion

  #region IUserAuthenticatorKeyStore

  /// <summary>
  /// Get the authenticator key for the specified <paramref name="user" />.
  /// </summary>
  /// <param name="user">The user whose security stamp should be set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the security stamp for the specified <paramref name="user"/>.</returns>
  public Task<string?> GetAuthenticatorKeyAsync(TUser user, CancellationToken cancellationToken = default)
  {
    return GetTokenAsync(user, InternalLoginProvider, AuthenticatorKeyTokenName, cancellationToken);
  }

  /// <summary>
  /// Sets the authenticator key for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose authenticator key should be set.</param>
  /// <param name="key">The authenticator key to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetAuthenticatorKeyAsync(TUser user, string key, CancellationToken cancellationToken = default)
  {
    return SetTokenAsync(user, InternalLoginProvider, AuthenticatorKeyTokenName, key, cancellationToken);
  }

  #endregion

  #region IUserClaimStore

  /// <summary>
  /// Get the claims associated with the specified <paramref name="user"/> as an asynchronous operation.
  /// </summary>
  /// <param name="user">The user whose claims should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the claims granted to a user.</returns>
  public async Task<IList<Claim>> GetClaimsAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    return mongoUser.Claims.Select(x => x.ToClaim()).ToList();
  }

  /// <summary>
  /// Adds the <paramref name="claims"/> given to the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to add the claim to.</param>
  /// <param name="claims">The claim to add to the user.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task AddClaimsAsync(TUser user, IEnumerable<Claim> claims, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(claims);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    foreach (Claim claim in claims)
    {
      var identityClaim = new IdentityUserClaim<string>();
      identityClaim.InitializeFromClaim(claim);
      mongoUser.Claims.Add(identityClaim);
    }
  }

  /// <summary>
  /// Replaces the <paramref name="claim"/> on the specified <paramref name="user"/>, with the <paramref name="newClaim"/>.
  /// </summary>
  /// <param name="user">The user to replace the claim on.</param>
  /// <param name="claim">The claim replace.</param>
  /// <param name="newClaim">The new claim replacing the <paramref name="claim"/>.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task ReplaceClaimAsync(TUser user, Claim claim, Claim newClaim,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(claim);
    ArgumentNullException.ThrowIfNull(newClaim);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    // Claims are tracked as a set of values, where an element changed in place is not detected,
    // so each matching claim is replaced with a new element
    for (var i = 0; i < mongoUser.Claims.Count; i++)
    {
      IdentityUserClaim<string> current = mongoUser.Claims[i];
      if (current.ClaimType != claim.Type || current.ClaimValue != claim.Value) continue;

      var replacement = new IdentityUserClaim<string>();
      replacement.InitializeFromClaim(newClaim);
      mongoUser.Claims[i] = replacement;
    }
  }

  /// <summary>
  /// Removes the <paramref name="claims"/> given from the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to remove the claims from.</param>
  /// <param name="claims">The claim to remove.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task RemoveClaimsAsync(TUser user, IEnumerable<Claim> claims,
    CancellationToken cancellationToken = default)
  {
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(claims);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    foreach (Claim claim in claims)
    {
      mongoUser.Claims.RemoveAll(x => x.ClaimType == claim.Type && x.ClaimValue == claim.Value);
    }
  }

  /// <summary>
  /// Retrieves all users with the specified claim.
  /// </summary>
  /// <param name="claim">The claim whose users should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> contains a list of users, if any, that contain the specified claim.
  /// </returns>
  public async Task<IList<TUser>> GetUsersForClaimAsync(Claim claim, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(claim);

    List<MongoUser<TKey, TUser>> users = await UserCollection.AsQueryable()
      .Where(u => u.Claims.Any(c => c.ClaimType == claim.Type && c.ClaimValue == claim.Value))
      .ToListAsync(cancellationToken)
      .ConfigureAwait(false);

    return users.Select(Track).Select(u => u.User).ToList();
  }

  #endregion

  #region IUserEmailStore

  /// <summary>
  /// Gets the email address for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose email should be returned.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The task object containing the results of the asynchronous operation, the email address for the specified <paramref name="user"/>.</returns>
  public Task<string?> GetEmailAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.Email);
  }

  /// <summary>
  /// Gets a flag indicating whether the email address for the specified <paramref name="user"/> has been verified, true if the email address is verified otherwise
  /// false.
  /// </summary>
  /// <param name="user">The user whose email confirmation status should be returned.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The task object containing the results of the asynchronous operation, a flag indicating whether the email address for the specified <paramref name="user"/>
  /// has been confirmed or not.
  /// </returns>
  public Task<bool> GetEmailConfirmedAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.EmailConfirmed);
  }

  /// <summary>
  /// Gets the user, if any, associated with the specified, normalized email address.
  /// </summary>
  /// <param name="normalizedEmail">The normalized email address to return the user for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The task object containing the results of the asynchronous lookup operation, the user if any associated with the specified normalized email address.
  /// </returns>
  public async Task<TUser?> FindByEmailAsync(string normalizedEmail, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoUser<TKey, TUser> mongoUser = await UserCollection.AsQueryable()
      .FirstOrDefaultAsync(u => u.User.NormalizedEmail == normalizedEmail, cancellationToken)
      .ConfigureAwait(false);

    return mongoUser == null ? null : Track(mongoUser).User;
  }

  /// <summary>
  /// Returns the normalized email for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose email address to retrieve.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The task object containing the results of the asynchronous lookup operation, the normalized email address if any associated with the specified user.
  /// </returns>
  public Task<string?> GetNormalizedEmailAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.NormalizedEmail);
  }

  /// <summary>
  /// Sets the flag indicating whether the specified <paramref name="user"/>'s email address has been confirmed or not.
  /// </summary>
  /// <param name="user">The user whose email confirmation status should be set.</param>
  /// <param name="confirmed">A flag indicating if the email address has been confirmed, true if the address is confirmed otherwise false.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The task object representing the asynchronous operation.</returns>
  public Task SetEmailConfirmedAsync(TUser user, bool confirmed, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.EmailConfirmed = confirmed;

    return Task.CompletedTask;
  }

  /// <summary>
  /// Sets the normalized email for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose email address to set.</param>
  /// <param name="normalizedEmail">The normalized email to set for the specified <paramref name="user"/>.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The task object representing the asynchronous operation.</returns>
  public Task SetNormalizedEmailAsync(TUser user, string? normalizedEmail,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.NormalizedEmail = normalizedEmail;
    return Task.CompletedTask;
  }

  /// <summary>
  /// Sets the <paramref name="email"/> address for a <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose email should be set.</param>
  /// <param name="email">The email to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The task object representing the asynchronous operation.</returns>
  public Task SetEmailAsync(TUser user, string? email, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.Email = email;
    return Task.CompletedTask;
  }

  #endregion

  #region IUserLockoutStore

  /// <summary>
  /// Retrieves the current failed access count for the specified <paramref name="user"/>..
  /// </summary>
  /// <param name="user">The user whose failed access count should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the failed access count.</returns>
  public Task<int> GetAccessFailedCountAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    return Task.FromResult(user.AccessFailedCount);
  }

  /// <summary>
  /// Retrieves a flag indicating whether user lockout is enabled for the specified user.
  /// </summary>
  /// <param name="user">The user whose ability to be locked out should be returned.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> that represents the asynchronous operation, true if a user can be locked out, otherwise false.
  /// </returns>
  public Task<bool> GetLockoutEnabledAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.LockoutEnabled);
  }

  /// <summary>
  /// Records that failed access has occurred, incrementing the failed access count.
  /// </summary>
  /// <param name="user">The user whose cancellation count should be incremented.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the incremented failed access count.</returns>
  public Task<int> IncrementAccessFailedCountAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.AccessFailedCount++;
    return Task.FromResult(user.AccessFailedCount);
  }

  /// <summary>
  /// Resets a user's failed access count.
  /// </summary>
  /// <param name="user">The user whose failed access count should be reset.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  /// <remarks>This is typically called after the account is successfully accessed.</remarks>
  public Task ResetAccessFailedCountAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.AccessFailedCount = 0;
    return Task.CompletedTask;
  }

  /// <summary>
  /// Gets the last <see cref="DateTimeOffset"/> a user's last lockout expired, if any.
  /// Any time in the past should be indicates a user is not locked out.
  /// </summary>
  /// <param name="user">The user whose lockout date should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// A <see cref="Task{TResult}"/> that represents the result of the asynchronous query, a <see cref="DateTimeOffset"/> containing the last time
  /// a user's lockout expired, if any.
  /// </returns>
  public Task<DateTimeOffset?> GetLockoutEndDateAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.LockoutEnd);
  }

  /// <summary>
  /// Locks out a user until the specified end date has passed. Setting a end date in the past immediately unlocks a user.
  /// </summary>
  /// <param name="user">The user whose lockout date should be set.</param>
  /// <param name="lockoutEnd">The <see cref="DateTimeOffset"/> after which the <paramref name="user"/>'s lockout should end.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetLockoutEndDateAsync(TUser user, DateTimeOffset? lockoutEnd,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.LockoutEnd = lockoutEnd;
    return Task.CompletedTask;
  }

  /// <summary>
  /// Set the flag indicating if the specified <paramref name="user"/> can be locked out..
  /// </summary>
  /// <param name="user">The user whose ability to be locked out should be set.</param>
  /// <param name="enabled">A flag indicating if lock out can be enabled for the specified <paramref name="user"/>.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetLockoutEnabledAsync(TUser user, bool enabled, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.LockoutEnabled = enabled;
    return Task.CompletedTask;
  }

  #endregion

  #region IUserLoginStore

  /// <summary>
  /// Adds the <paramref name="login"/> given to the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to add the login to.</param>
  /// <param name="login">The login to add to the user.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task AddLoginAsync(TUser user, UserLoginInfo login, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(login);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    var iul = new IdentityUserLogin<string>
    {
      UserId = ConvertIdToString(user.Id),
      LoginProvider = login.LoginProvider,
      ProviderDisplayName = login.ProviderDisplayName,
      ProviderKey = login.ProviderKey
    };

    mongoUser.Logins.Add(iul);
  }

  /// <summary>
  /// Removes the <paramref name="loginProvider"/> given from the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user to remove the login from.</param>
  /// <param name="loginProvider">The login to remove from the user.</param>
  /// <param name="providerKey">The key provided by the <paramref name="loginProvider"/> to identify a user.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public async Task RemoveLoginAsync(TUser user, string loginProvider, string providerKey,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    mongoUser.Logins.RemoveAll(x => x.LoginProvider == loginProvider && x.ProviderKey == providerKey);
  }

  /// <summary>
  /// Retrieves the user associated with the specified login provider and login provider key.
  /// </summary>
  /// <param name="loginProvider">The login provider who provided the <paramref name="providerKey"/>.</param>
  /// <param name="providerKey">The key provided by the <paramref name="loginProvider"/> to identify a user.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> for the asynchronous operation, containing the user, if any which matched the specified login provider and key.
  /// </returns>
  public async Task<TUser?> FindByLoginAsync(string loginProvider, string providerKey,
    CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    MongoUser<TKey, TUser>? mongoUser = await UserCollection.AsQueryable()
      .FirstOrDefaultAsync(u => u.Logins.Any(l => l.LoginProvider == loginProvider && l.ProviderKey == providerKey),
        cancellationToken)
      .ConfigureAwait(false);

    return mongoUser == null ? null : Track(mongoUser).User;
  }

  /// <summary>
  /// Retrieves the associated logins for the specified <param ref="user"/>.
  /// </summary>
  /// <param name="user">The user whose associated logins to retrieve.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> for the asynchronous operation, containing a list of <see cref="UserLoginInfo"/> for the specified <paramref name="user"/>, if any.
  /// </returns>
  public async Task<IList<UserLoginInfo>> GetLoginsAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    return mongoUser.Logins
      .Select(x => new UserLoginInfo(x.LoginProvider, x.ProviderKey, x.ProviderDisplayName))
      .ToList();
  }

  #endregion

  #region IUserPasswordStore

  /// <summary>
  /// Gets the password hash for a user.
  /// </summary>
  /// <param name="user">The user to retrieve the password hash for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> that contains the password hash for the user.</returns>
  public Task<string?> GetPasswordHashAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.PasswordHash);
  }

  /// <summary>
  /// Returns a flag indicating if the specified user has a password.
  /// </summary>
  /// <param name="user">The user to retrieve the password hash for.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>A <see cref="Task{TResult}"/> containing a flag indicating if the specified user has a password. If the
  /// user has a password the returned value with be true, otherwise it will be false.</returns>
  public Task<bool> HasPasswordAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.PasswordHash != null);
  }

  /// <summary>
  /// Sets the password hash for a user.
  /// </summary>
  /// <param name="user">The user to set the password hash for.</param>
  /// <param name="passwordHash">The password hash to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetPasswordHashAsync(TUser user, string? passwordHash, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.PasswordHash = passwordHash;

    return Task.CompletedTask;
  }

  #endregion

  #region IUserPhoneNumberStore

  /// <summary>
  /// Gets the telephone number, if any, for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose telephone number should be retrieved.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the user's telephone number, if any.</returns>
  public Task<string?> GetPhoneNumberAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.PhoneNumber);
  }

  /// <summary>
  /// Gets a flag indicating whether the specified <paramref name="user"/>'s telephone number has been confirmed.
  /// </summary>
  /// <param name="user">The user to return a flag for, indicating whether their telephone number is confirmed.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> that represents the asynchronous operation, returning true if the specified <paramref name="user"/> has a confirmed
  /// telephone number otherwise false.
  /// </returns>
  public Task<bool> GetPhoneNumberConfirmedAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.PhoneNumberConfirmed);
  }

  /// <summary>
  /// Sets the telephone number for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose telephone number should be set.</param>
  /// <param name="phoneNumber">The telephone number to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetPhoneNumberAsync(TUser user, string? phoneNumber, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.PhoneNumber = phoneNumber;
    return Task.CompletedTask;
  }

  /// <summary>
  /// Sets a flag indicating if the specified <paramref name="user"/>'s phone number has been confirmed..
  /// </summary>
  /// <param name="user">The user whose telephone number confirmation status should be set.</param>
  /// <param name="confirmed">A flag indicating whether the user's telephone number has been confirmed.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetPhoneNumberConfirmedAsync(TUser user, bool confirmed, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.PhoneNumberConfirmed = confirmed;

    return Task.CompletedTask;
  }

  #endregion

  #region IUserSecurityStampStore

  /// <summary>
  /// Get the security stamp for the specified <paramref name="user" />.
  /// </summary>
  /// <param name="user">The user whose security stamp should be set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation, containing the security stamp for the specified <paramref name="user"/>.</returns>
  public Task<string?> GetSecurityStampAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.SecurityStamp);
  }

  /// <summary>
  /// Sets the provided security <paramref name="stamp"/> for the specified <paramref name="user"/>.
  /// </summary>
  /// <param name="user">The user whose security stamp should be set.</param>
  /// <param name="stamp">The security stamp to set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetSecurityStampAsync(TUser user, string stamp, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(stamp);

    user.SecurityStamp = stamp;

    return Task.CompletedTask;
  }

  #endregion

  #region IUserTwoFactorRecoveryCodeStore

  /// <summary>
  /// Updates the recovery codes for the user while invalidating any previous recovery codes.
  /// </summary>
  /// <param name="user">The user to store new recovery codes for.</param>
  /// <param name="recoveryCodes">The new recovery codes for the user.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The new recovery codes for the user.</returns>
  public Task ReplaceCodesAsync(TUser user, IEnumerable<string> recoveryCodes,
    CancellationToken cancellationToken = default)
  {
    string mergedCodes = string.Join(";", recoveryCodes);
    return SetTokenAsync(user, InternalLoginProvider, RecoveryCodeTokenName, mergedCodes, cancellationToken);
  }

  /// <summary>
  /// Returns whether a recovery code is valid for a user. Note: recovery codes are only valid
  /// once, and will be invalid after use.
  /// </summary>
  /// <param name="user">The user who owns the recovery code.</param>
  /// <param name="code">The recovery code to use.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>True if the recovery code was found for the user.</returns>
  public async Task<bool> RedeemCodeAsync(TUser user, string code, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(code);

    string mergedCodes = await GetTokenAsync(user, InternalLoginProvider, RecoveryCodeTokenName, cancellationToken)
      .ConfigureAwait(false) ?? string.Empty;

    string[] splitCodes = mergedCodes.Split(';');
    if (!splitCodes.Contains(code)) return false;

    var updatedCodes = new List<string>(splitCodes.Where(s => s != code));
    await ReplaceCodesAsync(user, updatedCodes, cancellationToken).ConfigureAwait(false);
    return true;
  }

  /// <summary>
  /// Returns how many recovery code are still valid for a user.
  /// </summary>
  /// <param name="user">The user who owns the recovery code.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The number of valid recovery codes for the user.</returns>
  public async Task<int> CountCodesAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    string mergedCodes = await GetTokenAsync(user, InternalLoginProvider, RecoveryCodeTokenName, cancellationToken)
      .ConfigureAwait(false) ?? string.Empty;

    return mergedCodes.Length > 0 ? mergedCodes.Split(';').Length : 0;
  }

  #endregion

  #region IUserTwoFactorStore

  /// <summary>
  /// Returns a flag indicating whether the specified <paramref name="user"/> has two-factor authentication enabled or not,
  /// as an asynchronous operation.
  /// </summary>
  /// <param name="user">The user whose two-factor authentication enabled status should be set.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>
  /// The <see cref="Task"/> that represents the asynchronous operation, containing a flag indicating whether the specified
  /// <paramref name="user"/> has two-factor authentication enabled or not.
  /// </returns>
  public Task<bool> GetTwoFactorEnabledAsync(TUser user, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    return Task.FromResult(user.TwoFactorEnabled);
  }

  /// <summary>
  /// Sets a flag indicating whether the specified <paramref name="user"/> has two-factor authentication enabled or not,
  /// as an asynchronous operation.
  /// </summary>
  /// <param name="user">The user whose two-factor authentication enabled status should be set.</param>
  /// <param name="enabled">A flag indicating whether the specified <paramref name="user"/> has two-factor authentication enabled.</param>
  /// <param name="cancellationToken">The <see cref="CancellationToken"/> used to propagate notifications that the operation should be canceled.</param>
  /// <returns>The <see cref="Task"/> that represents the asynchronous operation.</returns>
  public Task SetTwoFactorEnabledAsync(TUser user, bool enabled, CancellationToken cancellationToken = default)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    user.TwoFactorEnabled = enabled;

    return Task.CompletedTask;
  }

  #endregion

#if NET10_0_OR_GREATER

  #region IUserPasskeyStore

  /// <summary>
  /// Adds a new passkey for the specified user or updates an existing one
  /// identified by the same credential id.
  /// </summary>
  /// <remarks>
  /// Like claims and logins, the change is saved by <see cref="UpdateAsync"/>, which <see cref="UserManager{TUser}"/>
  /// calls right after this method: the passkey is written together with the new concurrency stamp in a single update,
  /// and a conflicting change of the user is reported as a concurrency failure.
  /// </remarks>
  /// <param name="user">The user to add or update the passkey for.</param>
  /// <param name="passkey">The passkey information.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>A task that represents the asynchronous operation.</returns>
  public async Task AddOrUpdatePasskeyAsync(TUser user, UserPasskeyInfo passkey, CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(passkey);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    int index = mongoUser.Passkeys
      .FindIndex(p => p.CredentialId.SequenceEqual(passkey.CredentialId));

    if (index >= 0)
    {
      mongoUser.Passkeys[index].UpdateFromUserPasskeyInfo(passkey);
    }
    else
    {
      IdentityUserPasskey<string> userPasskey = CreateUserPasskey(user, passkey);
      mongoUser.Passkeys.Add(userPasskey);
    }
  }

  /// <summary>
  /// Retrieves all passkeys associated with the specified user.
  /// </summary>
  /// <param name="user">The user whose passkeys should be retrieved.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>A list of passkeys for the user.</returns>
  public async Task<IList<UserPasskeyInfo>> GetPasskeysAsync(TUser user, CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    return mongoUser.Passkeys.Select(p => p.ToUserPasskeyInfo()).ToList();
  }

  /// <summary>
  /// Finds a user by the specified passkey credential id.
  /// </summary>
  /// <param name="credentialId">The credential id to search for.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The user associated with the passkey, or <c>null</c> if none is found.</returns>
  public async Task<TUser?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(credentialId);

    MongoUser<TKey, TUser>? mongoUser = await UserCollection.AsQueryable()
      .FirstOrDefaultAsync(
        u => u.Passkeys.Any(p => p.CredentialId == credentialId),
        cancellationToken)
      .ConfigureAwait(false);

    return mongoUser == null ? null : Track(mongoUser).User;
  }

  /// <summary>
  /// Finds a specific passkey for the specified user by credential id.
  /// </summary>
  /// <param name="user">The user whose passkey should be retrieved.</param>
  /// <param name="credentialId">The credential id of the passkey.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The passkey if found; otherwise, <c>null</c>.</returns>
  public async Task<UserPasskeyInfo?> FindPasskeyAsync(
    TUser user,
    byte[] credentialId,
    CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(credentialId);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    IdentityUserPasskey<string>? passkey = mongoUser.Passkeys
      .FirstOrDefault(p => p.CredentialId.SequenceEqual(credentialId));

    return passkey?.ToUserPasskeyInfo();
  }

  /// <summary>
  /// Removes the specified passkey from the given user.
  /// </summary>
  /// <remarks>
  /// Like claims and logins, the change is saved by <see cref="UpdateAsync"/>, which <see cref="UserManager{TUser}"/>
  /// calls right after this method.
  /// </remarks>
  /// <param name="user">The user to remove the passkey from.</param>
  /// <param name="credentialId">The credential id of the passkey to remove.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>A task that represents the asynchronous operation.</returns>
  public async Task RemovePasskeyAsync(TUser user, byte[] credentialId, CancellationToken cancellationToken)
  {
    cancellationToken.ThrowIfCancellationRequested();
    ThrowIfDisposed();

    ArgumentNullException.ThrowIfNull(user);
    ArgumentNullException.ThrowIfNull(credentialId);

    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);

    mongoUser.Passkeys.RemoveAll(p => p.CredentialId.SequenceEqual(credentialId));
  }

  #endregion

#endif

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
    return Equals(id, default(TKey)) ? string.Empty : id.ToString()!;
  }

  /// <summary>
  /// Returns the tracked <see cref="MongoUser{TKey, TUser}"/> of the specified user, loading it from the database
  /// if this store does not track it yet.
  /// </summary>
  /// <remarks>
  /// The document is tracked with its stored state. The given instance then replaces the stored user when it has the
  /// same concurrency stamp, so every change made to it, even before the store saw it, is compared with the stored
  /// state. A stale instance (another concurrency stamp) is not attached: updating or deleting it reports a
  /// concurrency failure, as the stored user changed since that instance was loaded.
  /// </remarks>
  /// <param name="user">The user instance.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The tracked document, or <c>null</c> if the user does not exist.</returns>
  protected virtual async Task<MongoUser<TKey, TUser>?> FindOrLoadAsync(TUser user, CancellationToken cancellationToken)
  {
    MongoUser<TKey, TUser>? mongoUser = FindTracked(user.Id);

    if (mongoUser == null)
    {
      mongoUser = await UserCollection.AsQueryable()
        .FirstOrDefaultAsync(u => u.Id.Equals(user.Id), cancellationToken)
        .ConfigureAwait(false);

      if (mongoUser == null) return null;
      mongoUser = Track(mongoUser);
    }

    if (!ReferenceEquals(mongoUser.User, user) && mongoUser.User.ConcurrencyStamp == user.ConcurrencyStamp)
      mongoUser.User = user;

    return mongoUser;
  }

  /// <summary>
  /// Returns the tracked <see cref="MongoUser{TKey, TUser}"/> of the specified user, loading it if needed.
  /// </summary>
  /// <param name="user">The user instance.</param>
  /// <param name="cancellationToken">A token to cancel the operation.</param>
  /// <returns>The tracked document.</returns>
  /// <exception cref="InvalidOperationException">Thrown when the user does not exist.</exception>
  protected virtual async Task<MongoUser<TKey, TUser>> GetOrLoadAsync(TUser user, CancellationToken cancellationToken)
  {
    return await FindOrLoadAsync(user, cancellationToken).ConfigureAwait(false)
      ?? throw new InvalidOperationException($"User '{ConvertIdToString(user.Id)}' does not exist.");
  }

  /// <summary>
  /// Returns the document of the user if this store already tracks it (including users added but not saved yet).
  /// </summary>
  /// <param name="id">The identifier of the user.</param>
  /// <returns>The tracked document, or <c>null</c>.</returns>
  private MongoUser<TKey, TUser>? FindTracked(TKey id)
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
    BulkWriteResult<MongoUser<TKey, TUser>>? result;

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
  protected virtual Task<BulkWriteResult<MongoUser<TKey, TUser>>?> SaveChangesAsync(
    CancellationToken cancellationToken)
  {
    return SaveChangesAsync(UserCollection, cancellationToken: cancellationToken);
  }

  /// <summary>
  /// Finds a token for the specified user.
  /// </summary>
  /// <param name="user">The user.</param>
  /// <param name="loginProvider">The login provider.</param>
  /// <param name="name">The token name.</param>
  /// <param name="cancellationToken">The cancellation token.</param>
  /// <returns>The matching token, or <c>null</c> if not found.</returns>
  private async Task<IdentityUserToken<string>?> FindTokenAsync(TUser user, string loginProvider, string name,
    CancellationToken cancellationToken)
  {
    MongoUser<TKey, TUser> mongoUser = await GetOrLoadAsync(user, cancellationToken).ConfigureAwait(false);
    return mongoUser.Tokens.FirstOrDefault(x => x.LoginProvider == loginProvider && x.Name == name);
  }

#if NET10_0_OR_GREATER
  /// <summary>
  /// Called to create a new instance of a <see cref="IdentityUserPasskey{TKey}"/>.
  /// </summary>
  /// <param name="user">The user.</param>
  /// <param name="passkey">The passkey.</param>
  /// <returns>The created passkey entity.</returns>
  private IdentityUserPasskey<string> CreateUserPasskey(TUser user, UserPasskeyInfo passkey)
  {
    return new IdentityUserPasskey<string>
    {
      UserId = ConvertIdToString(user.Id),
      CredentialId = passkey.CredentialId,
      Data = new IdentityPasskeyData
      {
        PublicKey = passkey.PublicKey,
        Name = passkey.Name,
        CreatedAt = passkey.CreatedAt,
        Transports = passkey.Transports,
        SignCount = passkey.SignCount,
        IsUserVerified = passkey.IsUserVerified,
        IsBackupEligible = passkey.IsBackupEligible,
        IsBackedUp = passkey.IsBackedUp,
        AttestationObject = passkey.AttestationObject,
        ClientDataJson = passkey.ClientDataJson
      }
    };
  }
#endif

  /// <summary>
  /// Throws if this class has been disposed.
  /// </summary>
  protected void ThrowIfDisposed()
  {
    ObjectDisposedException.ThrowIf(_disposed, this);
  }

  /// <summary>
  /// Dispose the store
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
  /// <param name="userCollection">The user mongo collection.</param>
  /// <param name="describer">The <see cref="IdentityErrorDescriber"/> used to describe store errors.</param>
  /// <param name="config">The model configuration.</param>
  public UserOnlyStore(IMongoCollection<MongoUser<TKey, TUser>> userCollection,
    IdentityErrorDescriber? describer, IdentityModelBuilder config) : base(config)
  {
    UserCollection = userCollection;
    _errorDescriber = describer ?? new IdentityErrorDescriber();
  }

  #endregion
}
