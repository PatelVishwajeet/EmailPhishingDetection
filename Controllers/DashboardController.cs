using EmailPhishingDetection.Data;
using EmailPhishingDetection.Models;
using EmailPhishingDetection.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace EmailPhishingDetection.Controllers
{
    [Authorize]
    public class DashboardController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly UserManager<ApplicationUser> _userManager;

        public DashboardController(
            ApplicationDbContext context,
            UserManager<ApplicationUser> userManager)
        {
            _context = context;
            _userManager = userManager;
        }

        [HttpGet]
        public async Task<IActionResult> Index()
        {
            var userId = _userManager.GetUserId(User);

            if (string.IsNullOrEmpty(userId))
            {
                return Challenge();
            }

            // Retrieve only the current user's analyses
            var query = _context.EmailAnalyses
                .AsNoTracking()
                .Where(a => a.UserId == userId);

            // Calculate dashboard statistics
            var model = new DashboardViewModel
            {
                TotalAnalyses = await query.CountAsync(),

                SafeCount = await query.CountAsync(
                    a => a.RiskLevel == RiskLevel.Safe),

                SuspiciousCount = await query.CountAsync(
                    a => a.RiskLevel == RiskLevel.Suspicious),

                HighRiskCount = await query.CountAsync(
                    a => a.RiskLevel == RiskLevel.HighRisk),

                AverageRiskScore = Math.Round(
                    await query.AverageAsync(
                        a => (double?)a.RiskScore) ?? 0, 2),

                // Retrieve the latest five analyses
                RecentAnalyses = await query
                    .OrderByDescending(a => a.CreatedAt)
                    .ThenByDescending(a => a.Id)
                    .Take(5)
                    .ToListAsync()
            };

            return View(model);
        }
    }
}
