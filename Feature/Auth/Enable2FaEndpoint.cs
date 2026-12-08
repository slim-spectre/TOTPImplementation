using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class Enable2FaEndpoint
{
    public static void MapEnable2FaEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/account/2fa/enable", async (Enable2FaRequest dto, ClaimsPrincipal principal, UserManager<AppUser> userManager) =>
        {
            var userId = principal.FindFirst("sub")?.Value ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (userId is null)
                return Results.Unauthorized();

            var user = await userManager.FindByIdAsync(userId);
            if (user is null)
                return Results.Unauthorized();

            var cleanCode = dto.code.Replace(" ", "").Replace("-", "");
            var isValid = await userManager.VerifyTwoFactorTokenAsync(user, userManager.Options.Tokens.AuthenticatorTokenProvider, cleanCode);
            if (!isValid)
            {
                return Results.BadRequest(new { error = "Invalid code" });
            }
            await userManager.SetTwoFactorEnabledAsync(user, true);
            var recoveryCodes = await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
            return Results.Ok(new { recoveryCodes });

        }).RequireAuthorization("AccessTokenOnly");
    }
}

public record Enable2FaRequest(string code);