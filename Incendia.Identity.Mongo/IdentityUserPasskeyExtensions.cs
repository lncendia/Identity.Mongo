#if NET10_0_OR_GREATER
using Microsoft.AspNetCore.Identity;

namespace Incendia.Identity.Mongo;

/// <summary>
/// Extension methods for <see cref="IdentityUserPasskey{string}"/>.
/// </summary>
internal static class IdentityUserPasskeyExtensions
{
  extension(IdentityUserPasskey<string> passkey)
  {
    /// <summary>
    /// Updates the passkey data from a <see cref="UserPasskeyInfo"/> instance.
    /// </summary>
    /// <param name="passkeyInfo">The source passkey info.</param>
    public void UpdateFromUserPasskeyInfo(UserPasskeyInfo passkeyInfo)
    {
      passkey.Data.Name = passkeyInfo.Name;
      passkey.Data.SignCount = passkeyInfo.SignCount;
      passkey.Data.IsBackedUp = passkeyInfo.IsBackedUp;
      passkey.Data.IsUserVerified = passkeyInfo.IsUserVerified;
    }

    /// <summary>
    /// Converts the passkey to a <see cref="UserPasskeyInfo"/> instance.
    /// </summary>
    /// <returns>The corresponding <see cref="UserPasskeyInfo"/>.</returns>
    public UserPasskeyInfo ToUserPasskeyInfo()
    {
      return new UserPasskeyInfo(
        passkey.CredentialId,
        passkey.Data.PublicKey,
        passkey.Data.CreatedAt,
        passkey.Data.SignCount,
        passkey.Data.Transports,
        passkey.Data.IsUserVerified,
        passkey.Data.IsBackupEligible,
        passkey.Data.IsBackedUp,
        passkey.Data.AttestationObject,
        passkey.Data.ClientDataJson)
      {
        Name = passkey.Data.Name
      };
    }
  }
}
#endif
