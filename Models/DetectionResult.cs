using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace EmailPhishingDetection.Models
{
    public class DetectionResult
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public int EmailAnalysisId { get; set; }

        [ForeignKey(nameof(EmailAnalysisId))]
        public EmailAnalysis EmailAnalysis { get; set; } = null!;

        [Required]
        [MaxLength(2000)]
        public string Explanation { get; set; } = string.Empty;

        [Required]
        [MaxLength(2000)]
        public string SafetyAdvice { get; set; } = string.Empty;
    }
}