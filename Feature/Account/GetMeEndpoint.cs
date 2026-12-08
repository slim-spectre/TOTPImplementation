using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class GetMeEndpoint
{
    public static void MapGetMeEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/account/me", async (ClaimsPrincipal principal,UserManager<AppUser> userManager) =>
        {
            var userId = principal.FindFirst("sub")?.Value ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (userId is null)
            return Results.Unauthorized();

            var user = await userManager.FindByIdAsync(userId);
            if (user is null)
                return Results.Unauthorized();

            return Results.Ok(new
            {
                user.Id,
                user.Email,
                user.UserName,
                user.TwoFactorEnabled
            });
            
        }).RequireAuthorization("AccessTokenOnly");
    }
}
