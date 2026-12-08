using EmailPhishingDetection.Models;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace EmailPhishingDetection.Data
{
    public class ApplicationDbContext
        : IdentityDbContext<ApplicationUser>
    {
        public ApplicationDbContext(
            DbContextOptions<ApplicationDbContext> options)
            : base(options)
        {
        }

        public DbSet<EmailAnalysis> EmailAnalyses { get; set; }

        public DbSet<DetectionResult> DetectionResults { get; set; }

        public DbSet<DetectionIndicator> DetectionIndicators { get; set; }

        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);

            // One user can perform multiple email analyses
            builder.Entity<EmailAnalysis>()
                .HasOne(a => a.User)
                .WithMany()
                .HasForeignKey(a => a.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            // One email analysis has one detection result
            builder.Entity<DetectionResult>()
                .HasOne(r => r.EmailAnalysis)
                .WithOne()
                .HasForeignKey<DetectionResult>(
                    r => r.EmailAnalysisId)
                .OnDelete(DeleteBehavior.Cascade);

            // One email analysis can have multiple indicators
            builder.Entity<DetectionIndicator>()
                .HasOne(i => i.EmailAnalysis)
                .WithMany()
                .HasForeignKey(i => i.EmailAnalysisId)
                .OnDelete(DeleteBehavior.Cascade);

            // Improve analysis history query performance
            builder.Entity<EmailAnalysis>()
                .HasIndex(a => new { a.UserId, a.CreatedAt });

            // Prevent duplicate indicators for the same rule
            builder.Entity<DetectionIndicator>()
                .HasIndex(i => new
                {
                    i.EmailAnalysisId,
                    i.RuleCode
                })
                .IsUnique();
        }
    }
}
