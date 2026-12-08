using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

public class TokenService(JwtOptions options) : ITokenService
{
    private string BuildToken(IEnumerable<Claim> claims, TimeSpan lifetime)
    {
        var keyBytes = Encoding.UTF8.GetBytes(options.Key!);
        var signingKey = new SymmetricSecurityKey(keyBytes);
        var credentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: options.Issuer,
            audience: options.Audience,
            claims: claims,
            expires: DateTime.UtcNow.Add(lifetime),
            signingCredentials: credentials
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string GenerateShortTwoFactorToken(string userId)
    {
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, userId),
            new Claim("purpose", "2fa_challenge")
        };

        return BuildToken(claims, TimeSpan.FromMinutes(options.TwoFactorTokenMinutes));
    }

    public string GenerateAccessToken (AppUser user){
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id),
            new Claim("purpose", "access"),
            new Claim(JwtRegisteredClaimNames.Email, user.Email ?? ""),
            new Claim(JwtRegisteredClaimNames.Name, user.UserName ?? "")
        };

        return BuildToken(claims, TimeSpan.FromMinutes(options.AccessTokenMinutes));
    }

    public string? ValidateShortTwoFactorToken (string token)
    {
        var handler = new JwtSecurityTokenHandler();
        handler.MapInboundClaims = false;
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = options.Issuer,
            ValidateAudience = true,
            ValidAudience = options.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(options.Key!)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };

        try
        {
            var principal = handler.ValidateToken(token, validationParameters, out _);

            var purpose = principal.FindFirst("purpose")?.Value;
            if (purpose != "2fa_challenge")
            {
                return null;
            }

            return principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

        }catch
        {
            return null;
        }
    }
}
