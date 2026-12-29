##
# TimeTracker fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The shipped login page names the product in its heading and serves the
# product logo from a stable asset path:
#
#   <img src="/static/images/timetracker-logo-light.svg"
#        alt="TimeTracker Logo" ...>
#   <h1 ...>TimeTracker</h1>
#
# The pair of the product logo asset and the product heading keeps unrelated
# time-tracking tools, documentation pages and generic login screens out of
# this fingerprint. The login page does not expose a release, so no version is
# inferred; the Asteroid CVE-2026-161356 rule reads `/api/v1/info` itself.
##
timetracker_login = /(?=.*timetracker-logo-(?:light|dark)\.svg)(?=.*(?:<h1[^>]*>\s*TimeTracker\s*<\/h1>|alt=["']TimeTracker Logo["']))/im

Plugin.define do
  name "TimeTracker"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies DRYTRIX TimeTracker from its shipped login page: the product logo asset path and the TimeTracker heading. The login page does not expose a release."
  website "https://github.com/DRYTRIX/TimeTracker"

  matches [
    {
      :search => "body",
      :regexp => timetracker_login,
      :name => "TimeTracker login logo and heading",
    },
  ]
end
