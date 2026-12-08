using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

public static class Login2FaEndpoint
{
    public static void MapLogin2FaEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/auth/login/2fa", async (Login2FaRequest dto, ITokenService tokenService, UserManager<AppUser> userManager) =>
        {
            var userId = tokenService.ValidateShortTwoFactorToken(dto.twoFactorToken);
            if (userId == null) return Results.Unauthorized();

            var user = await userManager.FindByIdAsync(userId);
            if (user == null) return Results.Unauthorized();

            if (await userManager.IsLockedOutAsync(user)) return Results.StatusCode(StatusCodes.Status423Locked);

            if (dto.useRecoveryCode)
            {
                var redeem = await userManager.RedeemTwoFactorRecoveryCodeAsync(user, dto.code.Trim());
                if (!redeem.Succeeded) return Results.Unauthorized();
            }
            else
            {
                var cleanCode = dto.code.Replace(" ", "").Replace("-", "");
                var isValid = await userManager.VerifyTwoFactorTokenAsync(
                    user,
                    userManager.Options.Tokens.AuthenticatorTokenProvider,
                    cleanCode);

                if (!isValid)
                {
                    await userManager.AccessFailedAsync(user);
                    if (await userManager.IsLockedOutAsync(user)) return Results.StatusCode(StatusCodes.Status423Locked);
                    return Results.Unauthorized();
                }
            }
            await userManager.ResetAccessFailedCountAsync(user);
            var accessToken = tokenService.GenerateAccessToken(user);
            return Results.Ok(new { accessToken });
            
        });
    }
}


public record Login2FaRequest(string twoFactorToken, string code, bool useRecoveryCode = false);