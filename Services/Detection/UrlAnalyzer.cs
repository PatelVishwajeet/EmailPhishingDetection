using EmailPhishingDetection.Configuration;
using EmailPhishingDetection.Models;
using System.Net;
using System.Text.RegularExpressions;

namespace EmailPhishingDetection.Services.Detection
{
    public class UrlAnalyzer
    {
        private static readonly HashSet<string> ShortenerDomains =
            new(StringComparer.OrdinalIgnoreCase)
        {
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "goo.gl",
            "ow.ly",
            "is.gd",
            "buff.ly",
            "cutt.ly",
            "rb.gy",
            "shorturl.at"
        };

        private static readonly string[] RedirectParameters =
        {
            "redirect",
            "redirect_url",
            "redirect_uri",
            "returnurl",
            "return_url",
            "next",
            "destination",
            "url",
            "target"
        };

        public List<DetectionIndicator> Analyze(
            string content,
            DetectionOptions options)
        {
            var indicators = new List<DetectionIndicator>();

            bool hasIpUrl = false;
            bool hasShortener = false;
            bool hasMisleadingDomain = false;
            bool hasRedirection = false;

            var matches = Regex.Matches(
                content,
                @"(?:https?://|www\.)[^\s<>""']+",
                RegexOptions.IgnoreCase |
                RegexOptions.CultureInvariant,
                TimeSpan.FromSeconds(1));

            foreach (Match match in matches)
            {
                string url = match.Value.TrimEnd(
                    '.', ',', ';', ')', ']', '}');

                if (url.StartsWith(
                    "www.",
                    StringComparison.OrdinalIgnoreCase))
                {
                    url = "https://" + url;
                }

                if (!Uri.TryCreate(
                    url, UriKind.Absolute, out var uri))
                {
                    continue;
                }

                if (uri.Scheme != Uri.UriSchemeHttp &&
                    uri.Scheme != Uri.UriSchemeHttps)
                {
                    continue;
                }

                string host = uri.IdnHost
                    .Trim('[', ']')
                    .TrimEnd('.')
                    .ToLowerInvariant();

                // Detect IP-address-based URLs
                if (IPAddress.TryParse(host, out _))
                {
                    hasIpUrl = true;
                }

                // Detect URL shortening services
                if (ShortenerDomains.Any(domain =>
                    host.Equals(domain,
                        StringComparison.OrdinalIgnoreCase) ||
                    host.EndsWith("." + domain,
                        StringComparison.OrdinalIgnoreCase)))
                {
                    hasShortener = true;
                }

                // Detect potentially misleading URL structures
                if (!string.IsNullOrEmpty(uri.UserInfo) ||
                    host.Contains("xn--") ||
                    host.Count(c => c == '.') >= 4 ||
                    host.Count(c => c == '-') >= 3)
                {
                    hasMisleadingDomain = true;
                }

                // Detect possible redirection parameters
                string query = uri.Query.TrimStart('?');

                foreach (string parameter in query.Split(
                    '&', StringSplitOptions.RemoveEmptyEntries))
                {
                    string[] parts = parameter.Split('=', 2);

                    if (parts.Length != 2)
                    {
                        continue;
                    }

                    string name = Uri.UnescapeDataString(parts[0]);
                    string value = Uri.UnescapeDataString(parts[1]);

                    if (RedirectParameters.Contains(
                        name, StringComparer.OrdinalIgnoreCase) &&
                        (value.StartsWith("http://",
                            StringComparison.OrdinalIgnoreCase) ||
                         value.StartsWith("https://",
                            StringComparison.OrdinalIgnoreCase) ||
                         value.StartsWith("//")))
                    {
                        hasRedirection = true;
                    }
                }
            }

            if (hasIpUrl)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "IP_BASED_URL",
                    Title = "IP Address-Based URL",
                    Description =
                        "A link uses a numerical IP address instead of a domain name.",
                    Weight = options.IpBasedUrlWeight
                });
            }

            if (hasShortener)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "URL_SHORTENER",
                    Title = "URL Shortening Service",
                    Description =
                        "A shortened URL may conceal its actual destination.",
                    Weight = options.UrlShortenerWeight
                });
            }

            if (hasMisleadingDomain)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "MISLEADING_DOMAIN",
                    Title = "Potentially Misleading Domain",
                    Description =
                        "A URL contains structural characteristics that may make its destination difficult to identify.",
                    Weight = options.MisleadingDomainWeight
                });
            }

            if (hasRedirection)
            {
                indicators.Add(new DetectionIndicator
                {
                    RuleCode = "URL_REDIRECTION",
                    Title = "Suspicious Redirection Indicator",
                    Description =
                        "A URL contains a parameter referencing another web destination.",
                    Weight = options.RedirectionWeight
                });
            }

            return indicators;
        }
    }
}