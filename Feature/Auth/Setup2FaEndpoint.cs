using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class Setup2FaEndpoint
{
    public static void MapSetup2FaEndpoint (this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/account/2fa/setup", async (ClaimsPrincipal principal, UserManager<AppUser> userManager) =>
        {
            var userId = principal.FindFirst("sub")?.Value ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (userId is null)
            return Results.Unauthorized();

            var user = await userManager.FindByIdAsync(userId);
            if (user is null)
                return Results.Unauthorized();

            var key = await userManager.GetAuthenticatorKeyAsync(user);
            if (string.IsNullOrEmpty(key))
            {
                await userManager.ResetAuthenticatorKeyAsync(user);
                key = await userManager.GetAuthenticatorKeyAsync(user);
            }
            return Results.Ok(new { sharedKey = key });

        }).RequireAuthorization("AccessTokenOnly");
    }
}