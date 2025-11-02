using API_Login.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace API_Login.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize]
    public class UsersController : ControllerBase
    {
        private readonly UserManager<IdentityUser> _userManager;

        public UsersController(UserManager<IdentityUser> userManager)
        {
            _userManager = userManager;
        }

        // GET: api/users
        [HttpGet]
        public IActionResult GetAll()
        {
            var users = _userManager.Users.Select(u => new UserResponseDto
            {
                Id = u.Id,
                Email = u.Email ?? string.Empty
            }).ToList();

            return Ok(users);
        }

        // GET: api/users/{id}
        [HttpGet("{id}")]
        public async Task<IActionResult> GetById(string id)
        {
            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();
            return Ok(new UserResponseDto { Id = user.Id, Email = user.Email ?? string.Empty });
        }

        // PUT: api/users/{id} -> actualizar email y/o password
        [HttpPut("{id}")]
        public async Task<IActionResult> Update(string id, [FromBody] UpdateUserDto dto)
        {
            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            if (!string.IsNullOrWhiteSpace(dto.Email))
            {
                // verificar que no exista otro usuario con ese email
                var exists = await _userManager.FindByEmailAsync(dto.Email);
                if (exists != null && exists.Id != user.Id)
                    return BadRequest(new { message = "El email ya está en uso por otro usuario." });

                user.Email = dto.Email;
                user.UserName = dto.Email;
                var setEmailRes = await _userManager.UpdateAsync(user);
                if (!setEmailRes.Succeeded) return BadRequest(setEmailRes.Errors);
            }

            if (!string.IsNullOrWhiteSpace(dto.NewPassword))
            {
                // Si envían CurrentPassword intenta cambiar con ChangePassword => requiere current
                if (!string.IsNullOrWhiteSpace(dto.CurrentPassword))
                {
                    var changeRes = await _userManager.ChangePasswordAsync(user, dto.CurrentPassword, dto.NewPassword);
                    if (!changeRes.Succeeded) return BadRequest(changeRes.Errors);
                }
                else
                {
                    // Reset mediante token (útil para administrador)
                    var token = await _userManager.GeneratePasswordResetTokenAsync(user);
                    var resetRes = await _userManager.ResetPasswordAsync(user, token, dto.NewPassword);
                    if (!resetRes.Succeeded) return BadRequest(resetRes.Errors);
                }
            }

            return Ok(new { message = "Usuario actualizado." });
        }

        // DELETE: api/users/{id}
        [HttpDelete("{id}")]
        public async Task<IActionResult> Delete(string id)
        {
            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            var res = await _userManager.DeleteAsync(user);
            if (!res.Succeeded) return BadRequest(res.Errors);

            return Ok(new { message = "Usuario eliminado." });
        }
    }
}
