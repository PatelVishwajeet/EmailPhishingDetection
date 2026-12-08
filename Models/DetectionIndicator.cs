using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace EmailPhishingDetection.Models
{
    public class DetectionIndicator
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public int EmailAnalysisId { get; set; }

        [ForeignKey(nameof(EmailAnalysisId))]
        public EmailAnalysis EmailAnalysis { get; set; } = null!;

        [Required]
        [MaxLength(100)]
        public string RuleCode { get; set; } = string.Empty;

        [Required]
        [MaxLength(200)]
        public string Title { get; set; } = string.Empty;

        [Required]
        [MaxLength(1000)]
        public string Description { get; set; } = string.Empty;

        [Range(0, 100)]
        public int Weight { get; set; }
    }
}