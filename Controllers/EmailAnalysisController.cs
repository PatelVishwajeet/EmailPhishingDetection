using EmailPhishingDetection.Data;
using EmailPhishingDetection.Models;
using EmailPhishingDetection.Services.Interfaces;
using EmailPhishingDetection.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace EmailPhishingDetection.Controllers
{
    [Authorize]
    public class EmailAnalysisController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly IPhishingDetectionService _detectionService;
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly ILogger<EmailAnalysisController> _logger;

        public EmailAnalysisController(
            ApplicationDbContext context,
            IPhishingDetectionService detectionService,
            UserManager<ApplicationUser> userManager,
            ILogger<EmailAnalysisController> logger)
        {
            _context = context;
            _detectionService = detectionService;
            _userManager = userManager;
            _logger = logger;
        }

        // Display email analysis form
        [HttpGet]
        public IActionResult Index()
        {
            return View(new EmailAnalysisViewModel());
        }

        // Analyze submitted email
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Analyze(
            EmailAnalysisViewModel model)
        {
            if (!ModelState.IsValid)
            {
                return View("Index", model);
            }

            var userId = _userManager.GetUserId(User);

            if (string.IsNullOrEmpty(userId))
            {
                return Challenge();
            }

            try
            {
                // Run phishing detection engine
                var result = _detectionService.Analyze(model);

                // Create analysis record
                var analysis = new EmailAnalysis
                {
                    UserId = userId,
                    RiskScore = result.RiskScore,
                    RiskLevel = result.RiskLevel,
                    CreatedAt = result.CreatedAt
                };

                // Create detection result
                var detectionResult = new DetectionResult
                {
                    EmailAnalysis = analysis,
                    Explanation = result.Explanation,
                    SafetyAdvice = result.SafetyAdvice
                };

                _context.EmailAnalyses.Add(analysis);

                _context.DetectionResults.Add(detectionResult);

                // Save individual suspicious indicators
                foreach (var indicator in result.Indicators)
                {
                    indicator.EmailAnalysis = analysis;

                    _context.DetectionIndicators.Add(indicator);
                }

                // Save all records to SQLite
                await _context.SaveChangesAsync();

                return RedirectToAction(
                    nameof(Result),
                    new { id = analysis.Id });
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex, "Email analysis operation failed.");

                ModelState.AddModelError(
                    string.Empty,
                    "Unable to analyze the email. Please try again.");

                return View("Index", model);
            }
        }

        // Display saved detection result
        [HttpGet]
        public async Task<IActionResult> Result(int id)
        {
            var userId = _userManager.GetUserId(User);

            if (string.IsNullOrEmpty(userId))
            {
                return Challenge();
            }

            // Users can access only their own analyses
            var analysis = await _context.EmailAnalyses
                .AsNoTracking()
                .FirstOrDefaultAsync(a =>
                    a.Id == id && a.UserId == userId);

            if (analysis == null)
            {
                return NotFound();
            }

            var detectionResult = await _context.DetectionResults
                .AsNoTracking()
                .FirstOrDefaultAsync(r =>
                    r.EmailAnalysisId == id);

            if (detectionResult == null)
            {
                return NotFound();
            }

            var indicators = await _context.DetectionIndicators
                .AsNoTracking()
                .Where(i => i.EmailAnalysisId == id)
                .OrderByDescending(i => i.Weight)
                .ToListAsync();

            var model = new DetectionResultViewModel
            {
                AnalysisId = analysis.Id,
                RiskScore = analysis.RiskScore,
                RiskLevel = analysis.RiskLevel,
                CreatedAt = analysis.CreatedAt,
                Explanation = detectionResult.Explanation,
                SafetyAdvice = detectionResult.SafetyAdvice,
                Indicators = indicators
            };

            return View(model);
        }
    }
}