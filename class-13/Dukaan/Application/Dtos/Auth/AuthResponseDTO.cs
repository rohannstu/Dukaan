namespace Dukaan.Application.Dtos.Auth;

/// <summary>
/// Data Transfer Object for authentication responses.
/// </summary>
public record AuthResponseDTO(string Token, DateTime Expiration);