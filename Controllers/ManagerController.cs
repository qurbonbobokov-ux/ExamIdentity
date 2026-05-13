using JwtRoleAuthApi.Helpers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace JwtRoleAuthApi.Controllers;

[Authorize(Roles = $"{UserRoles.Admin},{UserRoles.Manager}")]
[ApiController]
[Route("api/[controller]")]
public class ManagerController : ControllerBase
{
    [HttpGet("manager-data")]
    public IActionResult GetManagerData()
    {
        return Ok("Для Admin и Manager.");
    }
}
