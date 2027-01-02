# Behavioral check for the OpenLearnX root status document plugin markers.
#
# Usage: ruby plugin_openlearnx_check.rb <plugins directory>
# Exits 1 if a genuine OpenLearnX root document does not match, or a lookalike
# matches. When WHATWEB_BINARY is set, the fixtures are also run through the
# real WhatWeb runtime.
require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "openlearnx")
ROOT_204 = File.read(File.join(FIXTURES, "root-2.0.4.json"))
ROOT_301 = File.read(File.join(FIXTURES, "root-3.0.1.json"))

PRETTY = <<~JSON
  {
    "status": "OpenLearnX Professional Dashboard API",
    "endpoints": {
      "comprehensive_stats": "/api/dashboard/comprehensive-stats",
      "health": "/api/health",
      "unique_certificates": "/certificate/<share_code>"
    }
  }
JSON

REORDERED = '{"endpoints":{"health":"/api/health","unique_certificates":"/certificate/<share_code>",' \
            '"comprehensive_stats":"/api/dashboard/comprehensive-stats"},' \
            '"status":"OpenLearnX Professional Dashboard API"}'

OTHER_PRODUCT = '{"status":"Other Product Dashboard API","endpoints":{"comprehensive_stats":' \
                '"/api/dashboard/comprehensive-stats","health":"/api/health",' \
                '"unique_certificates":"/certificate/<share_code>"}}'

STATUS_ONLY = '{"status":"OpenLearnX Professional Dashboard API","endpoints":{"health":"/api/health"}}'

ENDPOINTS_ONLY = '{"status":"Other API","endpoints":{"comprehensive_stats":' \
                 '"/api/dashboard/comprehensive-stats","health":"/api/health",' \
                 '"unique_certificates":"/certificate/<share_code>"}}'

PROSE_ONLY = "<html><head><title>OpenLearnX Professional Dashboard API</title></head>" \
             "<body>OpenLearnX dashboard API documentation with /api/health</body></html>"

HTML_EMBEDDED_JSON = '<html><body><pre>{"status":"OpenLearnX Professional Dashboard API",' \
                     '"comprehensive_stats":"/api/dashboard/comprehensive-stats",' \
                     '"health":"/api/health",' \
                     '"unique_certificates":"/certificate/<share_code>"}</pre></body></html>'

STATUS_SUFFIX = '{"status":"OpenLearnX Professional Dashboard API v2",' \
                '"endpoints":{"comprehensive_stats":"/api/dashboard/comprehensive-stats",' \
                '"health":"/api/health","unique_certificates":"/certificate/<share_code>"}}'

plugins_directory = ARGV[0] or abort "usage: ruby plugin_openlearnx_check.rb <plugins directory>"
load File.join(plugins_directory, "openlearnx.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }
regexp = match && match[:regexp]

failures = []
failures << "plugin name is not OpenLearnX" unless plugin.name == "OpenLearnX"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/th30d4y/OpenLearnX"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if match.nil?
failures << "no regexp" if regexp.nil?

cases = {
  "real 2.0.4 root document" => [ROOT_204, true],
  "real 3.0.1 fixed root document" => [ROOT_301, true],
  "pretty-printed root document" => [PRETTY, true],
  "reordered root document" => [REORDERED, true],
  "other product status" => [OTHER_PRODUCT, false],
  "status with only health endpoint" => [STATUS_ONLY, false],
  "endpoints with other status" => [ENDPOINTS_ONLY, false],
  "HTML prose mentioning OpenLearnX" => [PROSE_ONLY, false],
  "HTML page embedding the exact JSON snippets" => [HTML_EMBEDDED_JSON, false],
  "status with a suffix" => [STATUS_SUFFIX, false],
}

if regexp
  cases.each do |name, (body, expected)|
    actual = body.match?(regexp)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

abort failures.join("\n") unless failures.empty?
puts "openlearnx: all #{cases.length} root document cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected)|
    [name, [body, expected, nil, 200, "application/json"]]
  end
  check_whatweb_runtime("OpenLearnX", "openlearnx.rb", runtime_cases, plugins_directory)
end
