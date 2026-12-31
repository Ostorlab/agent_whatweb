# Behavioral check for the Citrix NetScaler plugin's landing and CSP markers.
#
# Usage: ruby plugin_citrix_netscaler_check.rb <plugins directory>

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0]
load File.join(plugins_directory, "citrix_netscaler.rb")
plugin = Plugin.plugins.fetch(0)

LOGON_BODY = <<~HTML
  <!DOCTYPE html><html><head><title>NetScaler Gateway</title></head>
  <body><h1>NetScaler Gateway</h1><form></form></body></html>
HTML
GENERIC_BODY = <<~HTML
  <!DOCTYPE html><html><head><title>Hello</title></head>
  <body>Generic application</body></html>
HTML
CSP_NETSCALER_CITRIXNG = "default-src 'self'; script-src 'self' citrixng://"
CSP_NETSCALER_NSGCLIENT = "default-src 'self'; script-src 'self' com.citrix.nsgclient://"
CSP_NETSCALER_NSGCEPA = "default-src 'self'; script-src 'self' nsgcepa://"
CSP_NETSCALER_REPORT_URI = "default-src 'self'; report-uri /nscsp_violation/report_uri"
CSP_NETSCALER_CITRIXNG_UPPER = "default-src 'self'; script-src 'self' CitrixNG://"
CSP_NETSCALER_NSGCLIENT_UPPER = "default-src 'self'; script-src 'self' COM.CITRIX.NSGCLIENT://"
CSP_NETSCALER_NSGCEPA_UPPER = "default-src 'self'; script-src 'self' NSGCEPA://"
CSP_NETSCALER_REPORT_URI_UPPER = "default-src 'self'; report-uri /NSCSP_VIOLATION/REPORT_URI"
CSP_GENERIC = "default-src 'self'; script-src 'self' https://cdn.example.com; report-uri /csp"

matches = plugin.matches
failures = []
failures << "plugin name is not Citrix-NetScaler" unless plugin.name == "Citrix-NetScaler"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")

def matches_with?(matches, body, headers)
  matches.any? do |match|
    search = match[:search]
    regexp = match[:regexp] || match[:version]
    next false unless regexp.is_a?(Regexp)
    value =
      case search
      when "body" then body
      when /\Aheaders\[(.+)\]\z/ then headers[Regexp.last_match(1)]
      else nil
      end
    !value.nil? && value.match?(regexp)
  end
end

cases = {
  "CSP citrixng token" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_CITRIXNG}, true],
  "CSP nsgclient token" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_NSGCLIENT}, true],
  "CSP nsgcepa token" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_NSGCEPA}, true],
  "CSP report-uri token" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_REPORT_URI}, true],
  "CSP citrixng token uppercase" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_CITRIXNG_UPPER}, true],
  "CSP nsgclient token uppercase" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_NSGCLIENT_UPPER}, true],
  "CSP nsgcepa token uppercase" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_NSGCEPA_UPPER}, true],
  "CSP report-uri token uppercase" => [LOGON_BODY, {"content-security-policy" => CSP_NETSCALER_REPORT_URI_UPPER}, true],
  "legacy Citrix NetScaler Server header" => [GENERIC_BODY, {"server" => "Citrix NetScaler"}, true],
  "legacy ELS NetScaler cookie" => [GENERIC_BODY, {"set-cookie" => "ELS-NETSCALER=1; path=/"}, true],
  "legacy NETSCALER version body" => ["<footer>NETSCALER-14.1.73.32</footer>", {}, true],
  "title-only NetScaler lookalike" => ["<html><head><title>NetScaler Gateway</title></head></html>", {}, false],
  "generic landing with unrelated CSP" => [GENERIC_BODY, {"content-security-policy" => CSP_GENERIC}, false],
  "prose page mentioning Citrix NetScaler" => ["<html><body>Citrix NetScaler documentation</body></html>", {}, false],
  "empty body" => ["", {}, false],
}

cases.each do |name, (body, headers, expected)|
  actual = matches_with?(matches, body, headers)
  failures << "#{name}: expected #{expected}, got #{actual}" unless actual == expected
end

abort failures.join("\n") unless failures.empty?
puts "citrix_netscaler: all #{cases.length} marker cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, headers, expected)|
    [name, [body, expected, nil, 200, "text/html; charset=utf-8", headers]]
  end
  check_whatweb_runtime("Citrix-NetScaler", "citrix_netscaler.rb", runtime_cases, plugins_directory)
end
