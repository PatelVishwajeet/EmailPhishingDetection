using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;

namespace EmailPhishingDetection.Services.Detection
{
    public class RiskScoreCalculator
    {
        public int CalculateScore(
            IEnumerable<DetectionIndicator> indicators)
        {
            // Count each detection rule only once
            int totalScore = indicators
                .GroupBy(i => i.RuleCode)
                .Sum(group => group.Max(
                    i => Math.Clamp(i.Weight, 0, 100)));

            // Keep the final score between 0 and 100
            return Math.Clamp(totalScore, 0, 100);
        }

        public RiskLevel Classify(
            int score,
            DetectionOptions options)
        {
            score = Math.Clamp(score, 0, 100);

            if (score >= options.HighRiskThreshold)
            {
                return RiskLevel.HighRisk;
            }

            if (score >= options.SuspiciousThreshold)
            {
                return RiskLevel.Suspicious;
            }

            return RiskLevel.Safe;
        }
    }
}
