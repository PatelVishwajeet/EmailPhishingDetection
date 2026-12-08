using EmailPhishingDetection.Models;

namespace EmailPhishingDetection.ViewModels
{
    public class DetectionResultViewModel
    {
        public int AnalysisId { get; set; }

        public int RiskScore { get; set; }

        public RiskLevel RiskLevel { get; set; }

        public string Explanation { get; set; } = string.Empty;

        public string SafetyAdvice { get; set; } = string.Empty;

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public List<DetectionIndicator> Indicators { get; set; }
            = new List<DetectionIndicator>();

        public string Classification => RiskLevel switch
        {
            RiskLevel.Safe => "Safe",
            RiskLevel.Suspicious => "Suspicious",
            RiskLevel.HighRisk => "High Risk",
            _ => "Unknown"
        };
    }
}
