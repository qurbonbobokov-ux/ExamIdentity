using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace JwtRoleAuthApi.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
public class ProfileController : ControllerBase
{
    [HttpGet("me")]
    public IActionResult Me()
    {
        return Ok(new
        {
            userName = User.Identity?.Name,
            userId = User.FindFirstValue(ClaimTypes.NameIdentifier),
            roles = User.FindAll(ClaimTypes.Role).Select(role => role.Value)
        });
    }
}
