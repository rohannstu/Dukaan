using Dukaan.Application.Dtos.Auth;

namespace Dukaan.Application.Interfaces;

public interface IAuthService
{
    /// <summary>
    /// Authenticates a user and returns an authentication response with JWT token.
    /// </summary>
    /// <param name="request">The login request containing email and password.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the authentication response.</returns>
    Task<AuthResponseDTO> LoginAsync(LoginRequestDTO request);
}
