using System.ComponentModel.DataAnnotations;

namespace EmailPhishingDetection.ViewModels
{
    public class EmailAnalysisViewModel
    {
        [Required(ErrorMessage = "Please enter the sender email address.")]
        [EmailAddress(ErrorMessage = "Please enter a valid email address.")]
        [StringLength(254)]
        [Display(Name = "Sender Email Address")]
        public string SenderEmail { get; set; } = string.Empty;

        [Required(ErrorMessage = "Please enter the email subject.")]
        [StringLength(500, ErrorMessage = "Subject cannot exceed 500 characters.")]
        [Display(Name = "Email Subject")]
        public string Subject { get; set; } = string.Empty;

        [Required(ErrorMessage = "Please enter the email body.")]
        [StringLength(20000, ErrorMessage = "Email body cannot exceed 20,000 characters.")]
        [DataType(DataType.MultilineText)]
        [Display(Name = "Email Body")]
        public string Body { get; set; } = string.Empty;
    }
}