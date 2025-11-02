using System.ComponentModel.DataAnnotations;

namespace API_Login.Models
{
    public class UpdateUserDto
    {
        [EmailAddress]
        public string? Email { get; set; }

        // Para cambiar password, enviamos newPassword y currentPassword (current optional si admin)
        [MinLength(6)]
        public string? NewPassword { get; set; }

        public string? CurrentPassword { get; set; }
    }
}
