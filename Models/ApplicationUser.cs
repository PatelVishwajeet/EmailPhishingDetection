using Microsoft.AspNetCore.Identity;

namespace EmailPhishingDetection.Models
{
    public class ApplicationUser : IdentityUser
    {
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}