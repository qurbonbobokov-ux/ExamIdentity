using JwtRoleAuthApi.DTOs;
using JwtRoleAuthApi.Helpers;
using JwtRoleAuthApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace JwtRoleAuthApi.Controllers;

[Authorize(Roles = UserRoles.Admin)]
[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager;

    public UsersController(
        UserManager<IdentityUser> userManager,
        RoleManager<IdentityRole> roleManager)
    {
        _userManager = userManager;
        _roleManager = roleManager;
    }

    [HttpGet]
    public async Task<IActionResult> GetUsers()
    {
        var users = new List<UserResponse>();

        foreach (var user in _userManager.Users.ToList())
        {
            users.Add(new UserResponse
            {
                Id = user.Id,
                UserName = user.UserName ?? string.Empty,
                Email = user.Email ?? string.Empty,
                Roles = await _userManager.GetRolesAsync(user)
            });
        }

        return Ok(users);
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> GetUserById(string id)
    {
        var user = await _userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound("Пользователь не найден.");
        }

        return Ok(new UserResponse
        {
            Id = user.Id,
            UserName = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = await _userManager.GetRolesAsync(user)
        });
    }

    [HttpPost]
    public async Task<IActionResult> CreateUser([FromBody] RegisterDto model)
    {
        if (!UserRoles.TryNormalize(model.Role, out var role))
        {
            return BadRequest("Роль должна быть Admin, Manager или User.");
        }

        var userByName = await _userManager.FindByNameAsync(model.UserName);
        if (userByName is not null)
        {
            return BadRequest("Пользователь с таким именем уже существует.");
        }

        var userByEmail = await _userManager.FindByEmailAsync(model.Email);
        if (userByEmail is not null)
        {
            return BadRequest("Пользователь с таким email уже существует.");
        }

        if (!await _roleManager.RoleExistsAsync(role))
        {
            var createRoleResult = await _roleManager.CreateAsync(new IdentityRole(role));
            if (!createRoleResult.Succeeded)
            {
                return BadRequest(createRoleResult.Errors);
            }
        }

        var user = new IdentityUser
        {
            UserName = model.UserName,
            Email = model.Email
        };

        var createResult = await _userManager.CreateAsync(user, model.Password);
        if (!createResult.Succeeded)
        {
            return BadRequest(createResult.Errors);
        }

        var roleResult = await _userManager.AddToRoleAsync(user, role);
        if (!roleResult.Succeeded)
        {
            await _userManager.DeleteAsync(user);
            return BadRequest(roleResult.Errors);
        }

        var response = new UserResponse
        {
            Id = user.Id,
            UserName = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = await _userManager.GetRolesAsync(user)
        };

        return CreatedAtAction(nameof(GetUserById), new { id = user.Id }, response);
    }

    [HttpPut("{id}")]
    public async Task<IActionResult> UpdateUser(string id, [FromBody] UpdateUserDto model)
    {
        if (!UserRoles.TryNormalize(model.Role, out var role))
        {
            return BadRequest("Роль должна быть Admin, Manager или User.");
        }

        var user = await _userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound("Пользователь не найден.");
        }

        if (!await _roleManager.RoleExistsAsync(role))
        {
            var createRoleResult = await _roleManager.CreateAsync(new IdentityRole(role));
            if (!createRoleResult.Succeeded)
            {
                return BadRequest(createRoleResult.Errors);
            }
        }

        user.UserName = model.UserName;
        user.Email = model.Email;

        var updateResult = await _userManager.UpdateAsync(user);
        if (!updateResult.Succeeded)
        {
            return BadRequest(updateResult.Errors);
        }

        var currentRoles = await _userManager.GetRolesAsync(user);
        await _userManager.RemoveFromRolesAsync(user, currentRoles);
        var addRoleResult = await _userManager.AddToRoleAsync(user, role);
        if (!addRoleResult.Succeeded)
        {
            return BadRequest(addRoleResult.Errors);
        }

        return Ok("Пользователь успешно обновлён.");
    }

    [HttpDelete("{id}")]
    public async Task<IActionResult> DeleteUser(string id)
    {
        var user = await _userManager.FindByIdAsync(id);
        if (user is null)
        {
            return NotFound("Пользователь не найден.");
        }

        var result = await _userManager.DeleteAsync(user);
        if (!result.Succeeded)
        {
            return BadRequest(result.Errors);
        }

        return Ok("Пользователь успешно удалён.");
    }
}
