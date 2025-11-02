using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace API_Login.Models
{

    public class APILoginDbContext : IdentityDbContext<IdentityUser>
    {
        public APILoginDbContext(DbContextOptions<APILoginDbContext> options) : base(options) { }
    }
}
