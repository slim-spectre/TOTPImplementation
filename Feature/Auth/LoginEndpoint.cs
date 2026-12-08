using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class LoginEndpoint
{
    public static void MapLoginEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/auth/login", async (LoginRequest dto, SignInManager<AppUser> signInManager, UserManager<AppUser> userManager, ITokenService tokenService) =>
        {
            var user = await userManager.FindByEmailAsync(dto.email);
            if (user == null) return Results.Unauthorized();

            var check = await signInManager.CheckPasswordSignInAsync(user, dto.password, lockoutOnFailure: true);

            if (check.IsLockedOut) return Results.StatusCode(StatusCodes.Status423Locked);
            if (!check.Succeeded) return Results.Unauthorized();
            
            var isTwoFactored = await userManager.GetTwoFactorEnabledAsync(user);
            if (isTwoFactored)
            {
                var twoFactorToken = tokenService.GenerateShortTwoFactorToken(user.Id);
                return Results.Ok(new { requiresTwoFactor = true, twoFactorToken = twoFactorToken });
            }
            var accessToken = tokenService.GenerateAccessToken(user);
            return Results.Ok(new { accessToken });
            
        });
    }
}


public record LoginRequest(string email, string password);