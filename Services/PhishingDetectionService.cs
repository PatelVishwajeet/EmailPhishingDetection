using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;
using EmailPhishingDetection.Services.Detection;
using EmailPhishingDetection.Services.Interfaces;
using EmailPhishingDetection.ViewModels;
using Microsoft.Extensions.Options;

namespace EmailPhishingDetection.Services
{
    public class PhishingDetectionService
        : IPhishingDetectionService
    {
        private readonly KeywordAnalyzer _keywordAnalyzer;
        private readonly UrlAnalyzer _urlAnalyzer;
        private readonly SenderAnalyzer _senderAnalyzer;
        private readonly AttachmentAnalyzer _attachmentAnalyzer;
        private readonly RiskScoreCalculator _riskCalculator;
        private readonly DetectionOptions _options;

        public PhishingDetectionService(
            KeywordAnalyzer keywordAnalyzer,
            UrlAnalyzer urlAnalyzer,
            SenderAnalyzer senderAnalyzer,
            AttachmentAnalyzer attachmentAnalyzer,
            RiskScoreCalculator riskCalculator,
            IOptions<DetectionOptions> options)
        {
            _keywordAnalyzer = keywordAnalyzer;
            _urlAnalyzer = urlAnalyzer;
            _senderAnalyzer = senderAnalyzer;
            _attachmentAnalyzer = attachmentAnalyzer;
            _riskCalculator = riskCalculator;
            _options = options.Value;
        }

        public DetectionResultViewModel Analyze(
            EmailAnalysisViewModel email)
        {
            ArgumentNullException.ThrowIfNull(email);

            var indicators = new List<DetectionIndicator>();

            // Analyze suspicious keywords
            indicators.AddRange(
                _keywordAnalyzer.Analyze(
                    email.Subject,
                    email.Body,
                    _options));

            // Analyze URLs
            indicators.AddRange(
                _urlAnalyzer.Analyze(
                    $"{email.Subject} {email.Body}",
                    _options));

            // Analyze sender information
            indicators.AddRange(
                _senderAnalyzer.Analyze(
                    email.SenderEmail,
                    _options));

            // Analyze attachment references
            indicators.AddRange(
                _attachmentAnalyzer.Analyze(
                    email.Subject,
                    email.Body,
                    _options));

            // Remove duplicate detection rules
            indicators = indicators
                .GroupBy(i => i.RuleCode)
                .Select(group => group
                    .OrderByDescending(i => i.Weight)
                    .First())
                .OrderByDescending(i => i.Weight)
                .ToList();

            // Calculate final risk score
            int riskScore =
                _riskCalculator.CalculateScore(indicators);

            // Determine risk classification
            RiskLevel riskLevel =
                _riskCalculator.Classify(riskScore, _options);

            // Return complete detection results
            return new DetectionResultViewModel
            {
                RiskScore = riskScore,
                RiskLevel = riskLevel,
                Explanation = GenerateExplanation(
                    riskLevel, indicators.Count),
                SafetyAdvice = GenerateSafetyAdvice(riskLevel),
                Indicators = indicators,
                CreatedAt = DateTime.UtcNow
            };
        }

        private static string GenerateExplanation(
            RiskLevel riskLevel,
            int indicatorCount)
        {
            return riskLevel switch
            {
                RiskLevel.HighRisk =>
                    $"The email contains {indicatorCount} suspicious " +
                    "indicator(s) and has a high heuristic risk score. " +
                    "It may be a phishing attempt.",

                RiskLevel.Suspicious =>
                    $"The email contains {indicatorCount} suspicious " +
                    "indicator(s). Additional verification is recommended.",

                RiskLevel.Safe =>
                    $"The email contains {indicatorCount} detected " +
                    "indicator(s) and has a low heuristic risk score. " +
                    "However, this does not guarantee that the email is safe.",

                _ => "The email risk level could not be determined."
            };
        }

        private static string GenerateSafetyAdvice(
            RiskLevel riskLevel)
        {
            return riskLevel switch
            {
                RiskLevel.HighRisk =>
                    "Do not click links, open attachments or share " +
                    "confidential information. Verify the sender using " +
                    "an official communication channel and report the email.",

                RiskLevel.Suspicious =>
                    "Verify the sender and inspect the email carefully. " +
                    "Avoid opening unexpected links or attachments " +
                    "until their legitimacy has been confirmed.",

                RiskLevel.Safe =>
                    "Continue following normal email security precautions. " +
                    "Never share passwords or OTPs and independently " +
                    "verify unexpected requests.",

                _ => "Exercise caution when interacting with this email."
            };
        }
    }
}