using Dukaan.Application.Dtos.Auth;
using Dukaan.Application.Interfaces;
using Dukaan.Infrastructure.Data.Model;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Dukaan.Infrastructure.Services;

/// <summary>
/// Service responsible for handling user authentication and JWT token generation.
/// This service provides secure login functionality for merchants in a multi-tenant application.
/// </summary>
/// <remarks>
/// This service uses ASP.NET Core Identity's UserManager for secure password validation
/// and follows security best practices by not exposing sensitive information in error messages.
/// The generated JWT tokens include tenant information for proper data isolation.
/// </remarks>
public class AuthService : IAuthService
{
    /// <summary>
    /// UserManager instance for handling user-related operations like finding users and validating passwords.
    /// </summary>
    /// <remarks>
    /// Using UserManager ensures secure password hashing and validation.
    /// It handles password complexity requirements and secure storage automatically.
    /// </remarks>
    private readonly UserManager<Merchant> _userManager;

    /// <summary>
    /// Configuration instance for accessing application settings like JWT keys and expiration times.
    /// </summary>
    /// <remarks>
    /// Configuration values are read from appsettings.json or environment variables.
    /// This allows for different settings in development, staging, and production environments.
    /// </remarks>
    private readonly IConfiguration _config;

    /// <summary>
    /// Initializes a new instance of the AuthService class.
    /// </summary>
    /// <param name="userManager">The UserManager instance for merchant user operations.</param>
    /// <param name="config">The configuration instance for accessing app settings.</param>
    /// <remarks>
    /// Constructor injection is used for dependency injection, making the service testable
    /// and allowing for easy mocking of dependencies in unit tests.
    /// </remarks>
    public AuthService(UserManager<Merchant> userManager, IConfiguration config)
    {
        _userManager = userManager;
        _config = config;
    }

    /// <summary>
    /// Authenticates a user with email and password, then generates and returns a JWT token.
    /// </summary>
    /// <param name="request">The login request containing email and password.</param>
    /// <returns>A task containing the authentication response with JWT token and expiration time.</returns>
    /// <exception cref="UnauthorizedAccessException">Thrown when email or password is invalid.</exception>
    /// <remarks>
    /// This method follows security best practices by:
    /// - Using UserManager for secure password validation
    /// - Not revealing whether email exists or password is wrong (same error message)
    /// - Generating JWT tokens with necessary claims for authorization
    /// - Including tenant information for multi-tenant isolation
    /// </remarks>
    public async Task<AuthResponseDTO> LoginAsync(LoginRequestDTO request)
    {
        // Step 1: Find user by email
        // Using UserManager.FindByEmailAsync ensures case-insensitive email lookup
        // and handles email normalization automatically
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user == null)
            throw new UnauthorizedAccessException("Invalid credentials");

        // Step 2: Check if password is correct
        // UserManager.CheckPasswordAsync handles password hashing and verification securely
        // It uses the configured password hasher and validates against stored hash
        var isValid = await _userManager.CheckPasswordAsync(user, request.Password);
        if (!isValid)
            throw new UnauthorizedAccessException("Invalid credentials");

        // Step 3: Create JWT token
        // Generate a secure JWT token containing user and tenant information
        var token = CreateJwtToken(user);

        // Step 4: Calculate expiration time
        // Read expiration time from configuration
        // Using UTC time ensures consistency across different server timezones
        var expirationMinutesText = _config["Jwt:ExpiresInMinutes"] ?? throw new InvalidOperationException("JWT expiration not configured");
        var expirationMinutes = int.Parse(expirationMinutesText);
        var expirationTime = DateTime.UtcNow.AddMinutes(expirationMinutes);

        // Step 5: Return response with token and expiration
        // The response includes both the token and its expiration time
        // This allows clients to know when to refresh the token
        return new AuthResponseDTO(token, expirationTime);
    }

    /// <summary>
    /// Creates a JWT token for the authenticated user with necessary claims.
    /// </summary>
    /// <param name="user">The authenticated merchant user.</param>
    /// <returns>A JWT token string containing user and tenant claims.</returns>
    /// <exception cref="InvalidOperationException">Thrown when JWT key is not configured.</exception>
    /// <remarks>
    /// The JWT token includes:
    /// - sub: Subject claim with user ID (standard JWT claim)
    /// - email: User's email address
    /// - tenant_id: Tenant identifier for multi-tenant data isolation
    ///
    /// This method uses symmetric encryption with HMAC-SHA256 for token signing.
    /// The token expiration is set to prevent indefinite validity.
    /// </remarks>
    private string CreateJwtToken(Merchant user)
    {
        // Get configuration values
        // JWT key should be a strong, randomly generated secret
        // Expiration time controls how long tokens remain valid
        var jwtKey = _config["Jwt:Key"];
        var expirationMinutesText = _config["Jwt:ExpiresInMinutes"] ?? throw new InvalidOperationException("JWT expiration not configured");
        var expirationMinutes = int.Parse(expirationMinutesText);

        // Create list of claims to include in token
        // Claims provide information about the user that can be used for authorization
        // and personalization in the application
        var claims = new List<Claim>
        {
            new Claim("sub", user.Id.ToString()),           // Subject - User ID (standard JWT claim)
            new Claim("email", user.Email ?? ""),           // Email claim for user identification
            new Claim("tenant_id", user.TenantId.ToString()) // Tenant ID for data isolation in multi-tenant app
        };

        // Create security key from the secret key
        // The key is used for signing the token to ensure its authenticity
        // Null check prevents runtime errors if configuration is missing
        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey ?? throw new InvalidOperationException("JWT Key not configured")));

        // Create signing credentials
        // HMAC-SHA256 provides strong cryptographic signing for the token
        var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

        // Create token descriptor with all token details
        // This object contains all the information needed to generate the JWT
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Expires = DateTime.UtcNow.AddMinutes(expirationMinutes),
            SigningCredentials = credentials
        };

        // Generate the token
        // JwtSecurityTokenHandler creates and signs the JWT according to the descriptor
        var tokenHandler = new JwtSecurityTokenHandler();
        var securityToken = tokenHandler.CreateToken(tokenDescriptor);

        // Convert token to string and return
        // The final token is a compact, URL-safe string that can be sent to clients
        var tokenString = tokenHandler.WriteToken(securityToken);
        return tokenString;
    }
}
