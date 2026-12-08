namespace EmailPhishingDetection.Configuration
{
    public class DetectionOptions
    {
        public const string SectionName = "DetectionSettings";

        // Risk classification thresholds
        public int SuspiciousThreshold { get; set; } = 30;
        public int HighRiskThreshold { get; set; } = 70;

        // Keyword detection weights
        public int UrgentLanguageWeight { get; set; } = 10;
        public int PhishingPhraseWeight { get; set; } = 10;
        public int PasswordRequestWeight { get; set; } = 25;
        public int FinancialRequestWeight { get; set; } = 20;

        // URL detection weights
        public int IpBasedUrlWeight { get; set; } = 25;
        public int UrlShortenerWeight { get; set; } = 15;
        public int MisleadingDomainWeight { get; set; } = 20;
        public int RedirectionWeight { get; set; } = 15;

        // Sender detection weight
        public int SuspiciousSenderWeight { get; set; } = 15;

        // Attachment detection weight
        public int SuspiciousAttachmentWeight { get; set; } = 15;
    }
}