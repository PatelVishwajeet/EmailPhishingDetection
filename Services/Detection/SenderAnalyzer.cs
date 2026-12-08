using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;
using System.Net.Mail;

namespace EmailPhishingDetection.Services.Detection
{
    public class SenderAnalyzer
    {
        private static readonly HashSet<string> PublicEmailDomains =
            new(StringComparer.OrdinalIgnoreCase)
        {
            "gmail.com",
            "yahoo.com",
            "outlook.com",
            "hotmail.com",
            "aol.com",
            "proton.me",
            "protonmail.com"
        };

        private static readonly string[] SensitiveSenderNames =
        {
            "bank",
            "security",
            "verification",
            "payment",
            "billing",
            "account",
            "support",
            "official",
            "administrator"
        };

        public List<DetectionIndicator> Analyze(
            string senderEmail,
            DetectionOptions options)
        {
            var indicators = new List<DetectionIndicator>();
            var reasons = new List<string>();

            if (!MailAddress.TryCreate(
                senderEmail, out var address))
            {
                reasons.Add(
                    "The sender email address has an invalid structure.");
            }
            else
            {
                string localPart = address.User.ToLowerInvariant();

                string domain = address.Host
                    .TrimEnd('.')
                    .ToLowerInvariant();

                // Detect excessive digits in sender name
                if (localPart.Count(char.IsDigit) >= 6)
                {
                    reasons.Add(
                        "The sender name contains an unusually high number of digits.");
                }

                // Detect unusual domain structure
                if (domain.Count(c => c == '-') >= 3 ||
                    domain.Count(c => c == '.') >= 4)
                {
                    reasons.Add(
                        "The sender domain contains an unusual structure.");
                }

                // Detect internationalized domain indicators
                if (domain.Contains("xn--") ||
                    domain.Any(c => c > 127))
                {
                    reasons.Add(
                        "The sender uses an internationalized domain that requires additional verification.");
                }

                // Detect security-related names using public email
                bool isPublicDomain =
                    PublicEmailDomains.Contains(domain);

                bool hasSensitiveName =
                    SensitiveSenderNames.Any(keyword =>
                        localPart.Contains(keyword,
                            StringComparison.OrdinalIgnoreCase));

                if (isPublicDomain && hasSensitiveName)
                {
                    reasons.Add(
                        "The sender uses an organization-related name with a public email provider.");
                }
            }

            // Add only one indicator for sender-related findings
            if (reasons.Count > 0)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "SUSPICIOUS_SENDER",
                    Title = "Suspicious Sender Information",
                    Description = string.Join(" ", reasons),
                    Weight = options.SuspiciousSenderWeight
                });
            }

            return indicators;
        }
    }
}
