using EmailPhishingDetection.Models;

namespace EmailPhishingDetection.ViewModels
{
    public class DashboardViewModel
    {
        // Total number of analyzed emails
        public int TotalAnalyses { get; set; }

        // Number of safe emails
        public int SafeCount { get; set; }

        // Number of suspicious emails
        public int SuspiciousCount { get; set; }

        // Number of high-risk emails
        public int HighRiskCount { get; set; }

        // Average risk score
        public double AverageRiskScore { get; set; }

        // Safe email percentage
        public double SafePercentage =>
            TotalAnalyses == 0 ? 0 :
            Math.Round(
                (double)SafeCount / TotalAnalyses * 100, 2);

        // Suspicious email percentage
        public double SuspiciousPercentage =>
            TotalAnalyses == 0 ? 0 :
            Math.Round(
                (double)SuspiciousCount / TotalAnalyses * 100, 2);

        // High-risk email percentage
        public double HighRiskPercentage =>
            TotalAnalyses == 0 ? 0 :
            Math.Round(
                (double)HighRiskCount / TotalAnalyses * 100, 2);

        // Recent email analyses
        public List<EmailAnalysis> RecentAnalyses { get; set; }
            = new List<EmailAnalysis>();
    }
}