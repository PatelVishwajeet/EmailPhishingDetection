using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;
using System.Text.RegularExpressions;

namespace EmailPhishingDetection.Services.Detection
{
    public class KeywordAnalyzer
    {
        private static readonly string[] UrgentKeywords =
        {
            "urgent",
            "immediately",
            "act now",
            "final warning",
            "account suspended",
            "account terminated",
            "limited time",
            "action required",
            "within 24 hours",
            "last chance"
        };

        private static readonly string[] PhishingKeywords =
        {
            "verify your account",
            "confirm your identity",
            "you have won",
            "claim your prize",
            "unusual activity",
            "account verification",
            "security alert",
            "update your account",
            "click here to verify",
            "claim your reward"
        };

        private static readonly string[] PasswordKeywords =
        {
            "enter your password",
            "provide your password",
            "confirm your password",
            "share your password",
            "send your password",
            "enter your otp",
            "share your otp",
            "provide your otp",
            "send your credentials",
            "submit your login details"
        };

        private static readonly string[] FinancialKeywords =
        {
            "provide your bank details",
            "enter your card number",
            "confirm your credit card",
            "share your bank details",
            "enter your cvv",
            "provide your pin",
            "send your bank account details",
            "update your payment information"
        };

        public List<DetectionIndicator> Analyze(
            string subject,
            string body,
            DetectionOptions options)
        {
            var indicators = new List<DetectionIndicator>();

            string content = Regex.Replace(
                $"{subject} {body}",
                @"\s+",
                " ").Trim();

            if (ContainsKeyword(content, UrgentKeywords))
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "URGENT_LANGUAGE",
                    Title = "Urgent or Threatening Language",
                    Description =
                        "The email uses pressure or urgency to encourage immediate action.",
                    Weight = options.UrgentLanguageWeight
                });
            }

            if (ContainsKeyword(content, PhishingKeywords))
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "PHISHING_PHRASE",
                    Title = "Suspicious Phishing Phrase",
                    Description =
                        "The email contains phrases commonly associated with phishing attempts.",
                    Weight = options.PhishingPhraseWeight
                });
            }

            if (ContainsKeyword(content, PasswordKeywords))
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "PASSWORD_REQUEST",
                    Title = "Password or OTP Request",
                    Description =
                        "The email requests sensitive authentication information.",
                    Weight = options.PasswordRequestWeight
                });
            }

            if (ContainsKeyword(content, FinancialKeywords))
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "FINANCIAL_REQUEST",
                    Title = "Sensitive Financial Information Request",
                    Description =
                        "The email requests confidential banking or payment information.",
                    Weight = options.FinancialRequestWeight
                });
            }

            return indicators;
        }

        private static bool ContainsKeyword(
            string content,
            IEnumerable<string> keywords)
        {
            return keywords.Any(keyword =>
                Regex.IsMatch(
                    content,
                    @"\b" + Regex.Escape(keyword) + @"\b",
                    RegexOptions.IgnoreCase |
                    RegexOptions.CultureInvariant,
                    TimeSpan.FromSeconds(1)));
        }
    }
}