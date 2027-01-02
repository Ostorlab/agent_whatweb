##
# OpenLearnX fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The OpenLearnX Flask backend root answers a JSON status document with the
# product status and its dashboard endpoint paths:
#
#   {"endpoints":{"comprehensive_stats":"/api/dashboard/comprehensive-stats",
#                 "health":"/api/health",
#                 "unique_certificates":"/certificate/<share_code>", ...},
#    "status":"OpenLearnX Professional Dashboard API", ...}
#
# Requiring the exact product status string and the comprehensive-stats,
# health and unique-certificates endpoint paths identifies the product and
# rejects JSON or HTML documents that only mention OpenLearnX. The root
# document's `version` string ("5.0.0 - BLUEPRINT-BASED CERTIFICATE SYSTEM")
# is an internal component label shared by vulnerable 2.0.4 and fixed 3.0.1,
# so version extraction is a recorded gap; the companion CVE-2026-163975 check
# is behavioural and never version-gated.
##
openlearnx_landing = /\A\s*\{(?=.*"status"\s*:\s*"OpenLearnX Professional Dashboard API")(?=.*"comprehensive_stats"\s*:\s*"\/api\/dashboard\/comprehensive-stats")(?=.*"health"\s*:\s*"\/api\/health")(?=.*"unique_certificates"\s*:\s*"\/certificate\/<share_code>")/m

Plugin.define do
  name "OpenLearnX"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OpenLearnX, the open-source self-hosted learning platform, from the product status string and dashboard endpoint paths in its Flask backend root JSON document. The root document's version string is an internal component label shared across releases, so version extraction is a gap."
  website "https://github.com/th30d4y/OpenLearnX"

  matches [
    {
      :search => "body",
      :regexp => openlearnx_landing,
      :name => "OpenLearnX dashboard API status document",
    },
  ]
end
