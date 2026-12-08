using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class RegisterEndpoint
{
    public static void MapRegisterEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/auth/register", async (RegisterRequest dto, UserManager<AppUser> userManager) =>
        {
            var newUser = new AppUser
            {
                UserName = dto.email,
                Email = dto.email,
                EmailConfirmed = true
            };

            var result = await userManager.CreateAsync(newUser, dto.password);
            if (!result.Succeeded)
                return Results.BadRequest(result.Errors);

            return Results.Created();
        });
    }
}


public record RegisterRequest(string email, string password);