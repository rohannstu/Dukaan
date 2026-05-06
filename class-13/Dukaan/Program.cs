using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Dukaan.Infrastructure.Services;
using Dukaan.Infrastructure.Data.Model;
using Dukaan.Infrastructure.Data.DbContext;
using Dukaan.Infrastructure.Data.Repositories;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using Dukaan.Application.Interfaces;

var builder = WebApplication.CreateBuilder(args);

// --- 1. Service Registration Section ---
// This is where we register dependencies for the built-in Dependency Injection (DI) container.

// Register the Database Context with PostgreSQL support
builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection"));
});

// Register ASP.NET Core Identity for authentication
builder.Services.AddIdentity<Merchant, IdentityRole<Guid>>()
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

// Configure JWT Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    var jwtSettings = builder.Configuration.GetSection("Jwt");
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = false, 
        ValidateAudience = false, 
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = jwtSettings["Issuer"],
        ValidAudience = jwtSettings["Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSettings["Key"]!))
    };
});

// Add authorization
builder.Services.AddAuthorization();

// Register application-specific services and repositories
builder.Services.AddScoped<TenantService>();
builder.Services.AddScoped(typeof(Repository<>)); // Registers the generic repository
builder.Services.AddScoped<IAuthService, AuthService>();

builder.Services.AddScoped<IAuthService, AuthService>();

// Register OpenAPI (Swagger) for API documentation
builder.Services.AddOpenApi();

// Register MVC controllers
builder.Services.AddControllers();

var app = builder.Build();

// --- 2. Seed Data Section ---
// Create a default tenant and merchant for development/testing if they don't exist
using (var scope = app.Services.CreateScope())
{
    var services = scope.ServiceProvider;
    try
    {
        var userManager = services.GetRequiredService<UserManager<Merchant>>();
        var tenantRepository = services.GetRequiredService<Repository<Dukaan.Domain.Entities.Tenant>>();
        var config = services.GetRequiredService<IConfiguration>();
        
        // Seed a test tenant and merchant
        var testEmail = "user@example.com";
        var existingUser = await userManager.FindByEmailAsync(testEmail);
        if (existingUser == null)
        {
            var tenantId = Guid.NewGuid();
            
            // Create tenant first
            var tenant = new Dukaan.Domain.Entities.Tenant
            {
                Id = tenantId,
                StoreName = "Test Store",
                Slug = "test-store",
                Category = "Test Category",
                Country = "Test Country"
            };
            await tenantRepository.AddAsync(tenant);
            await tenantRepository.SaveChangesAsync();
            
            // Then create merchant
            var merchant = new Merchant
            {
                Id = Guid.NewGuid(),
                UserName = testEmail,
                Email = testEmail,
                PhoneNumber = "+1234567890",
                TenantId = tenantId,
                EmailConfirmed = true
            };
            
            var result = await userManager.CreateAsync(merchant, "password");
            if (result.Succeeded)
            {
                Console.WriteLine("Test user created: user@example.com / password");
            }
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"Seed data error: {ex.Message}");
    }
}

// --- 3. Middleware Pipeline Section ---
// This defines the order in which HTTP requests are processed.

if (app.Environment.IsDevelopment())
{
    // Enables the interactive Swagger UI in development mode
    app.MapOpenApi();
}

// Redirects HTTP requests to HTTPS
app.UseHttpsRedirection();

// Enable authentication and authorization middleware
app.UseAuthentication();
app.UseAuthorization();

// Maps controller routes (e.g., [Route("api/[controller]")])
app.MapControllers();

// Starts the application
app.Run();