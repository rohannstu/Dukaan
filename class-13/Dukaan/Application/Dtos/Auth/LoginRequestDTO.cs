namespace Dukaan.Application.Dtos.Auth;

/// <summary>
/// Data Transfer Object for login requests.
/// </summary>
public record LoginRequestDTO(string Email, string Password);