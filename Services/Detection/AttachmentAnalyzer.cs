using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;
using System.Text.RegularExpressions;

namespace EmailPhishingDetection.Services.Detection
{
    public class AttachmentAnalyzer
    {
        private static readonly string[] DangerousExtensions =
        {
            ".exe",
            ".bat",
            ".cmd",
            ".scr",
            ".vbs",
            ".js",
            ".msi",
            ".ps1",
            ".jar",
            ".hta",
            ".lnk",
            ".com",
            ".docm",
            ".xlsm"
        };

        private static readonly string[] SuspiciousPhrases =
        {
            "enable macros",
            "enable editing",
            "enable content",
            "run the attached file",
            "execute the attachment",
            "open the attachment immediately",
            "install the attached file",
            "disable antivirus",
            "open the unexpected attachment"
        };

        public List<DetectionIndicator> Analyze(
            string subject,
            string body,
            DetectionOptions options)
        {
            var indicators = new List<DetectionIndicator>();
            var reasons = new List<string>();

            string content = Regex.Replace(
                $"{subject} {body}",
                @"\s+",
                " ").Trim();

            // Detect potentially dangerous file references
            bool hasDangerousExtension =
                DangerousExtensions.Any(extension =>
                    Regex.IsMatch(
                        content,
                        @"(?<![\w./@-])[\w-][\w.-]*" +
                        Regex.Escape(extension) +
                        @"(?![\w./@-])",
                        RegexOptions.IgnoreCase |
                        RegexOptions.CultureInvariant,
                        TimeSpan.FromSeconds(1)));

            if (hasDangerousExtension)
            {
                reasons.Add(
                    "The email references a potentially dangerous file type.");
            }

            // Detect suspicious attachment instructions
            bool hasSuspiciousPhrase =
                SuspiciousPhrases.Any(phrase =>
                    Regex.IsMatch(
                        content,
                        @"\b" + Regex.Escape(phrase) + @"\b",
                        RegexOptions.IgnoreCase |
                        RegexOptions.CultureInvariant,
                        TimeSpan.FromSeconds(1)));

            if (hasSuspiciousPhrase)
            {
                reasons.Add(
                    "The email contains potentially unsafe attachment instructions.");
            }

            // Add one attachment-related indicator
            if (reasons.Count > 0)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "SUSPICIOUS_ATTACHMENT",
                    Title = "Suspicious Attachment Reference",
                    Description = string.Join(" ", reasons),
                    Weight = options.SuspiciousAttachmentWeight
                });
            }

            return indicators;
        }
    }
}
