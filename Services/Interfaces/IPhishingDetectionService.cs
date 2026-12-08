using EmailPhishingDetection.ViewModels;

namespace EmailPhishingDetection.Services.Interfaces
{
    public interface IPhishingDetectionService
    {
        DetectionResultViewModel Analyze(
            EmailAnalysisViewModel email);
    }
}