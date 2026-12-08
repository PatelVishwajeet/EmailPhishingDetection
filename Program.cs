using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Data;
using EmailPhishingDetection.Models;
using EmailPhishingDetection.Services;
using EmailPhishingDetection.Services.Detection;
using EmailPhishingDetection.Services.Interfaces;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// Configure SQLite database
var connectionString = builder.Configuration
    .GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException(
        "Database connection string not found.");

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(connectionString));

// Configure ASP.NET Core Identity
builder.Services.AddDefaultIdentity<ApplicationUser>(options =>
{
    options.SignIn.RequireConfirmedAccount = false;

    // Password security settings
    options.Password.RequiredLength = 8;
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireUppercase = true;
    options.Password.RequireNonAlphanumeric = true;

    // User settings
    options.User.RequireUniqueEmail = true;

    // Account lockout settings
    options.Lockout.DefaultLockoutTimeSpan =
        TimeSpan.FromMinutes(5);

    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;
})
.AddRoles<IdentityRole>()
.AddEntityFrameworkStores<ApplicationDbContext>();

// Configure phishing detection settings
builder.Services.Configure<DetectionOptions>(
    builder.Configuration.GetSection(
        DetectionOptions.SectionName));

// Register individual detection analyzers
builder.Services.AddSingleton<KeywordAnalyzer>();
builder.Services.AddSingleton<UrlAnalyzer>();
builder.Services.AddSingleton<SenderAnalyzer>();
builder.Services.AddSingleton<AttachmentAnalyzer>();
builder.Services.AddSingleton<RiskScoreCalculator>();

// Register the main phishing detection service
builder.Services.AddScoped<
    IPhishingDetectionService,
    PhishingDetectionService>();

// Add MVC and Razor Pages services
builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages();

var app = builder.Build();

// Configure error handling
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

// Authentication and authorization
app.UseAuthentication();
app.UseAuthorization();

// Configure default MVC route
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

// Enable Identity Razor Pages
app.MapRazorPages();

app.Run();