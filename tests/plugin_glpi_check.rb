# Behavioral check for the GLPI plugin's product markers.
#
# Usage: ruby plugin_glpi_check.rb <plugins directory>
# Exits 1 if a genuine GLPI landing does not match, or a lookalike does.

require_relative "whatweb_plugin_stub"

LANDING = <<~HTML
  <!DOCTYPE html>
  <html lang="en" data-glpi-theme="auror">
  <head>
    <title>GLPI - Authentication</title>
    <meta property="glpi:csrf_token" content="0123456789abcdef">
  </head>
  <body><form action="/front/login.php"></form></body>
  </html>
HTML

LEGACY_95_LANDING = <<~HTML
  <!DOCTYPE html>
  <html>
  <head><title>GLPI - Authentication</title></head>
  <body>
    <h1 id="logo_login"><img src="/pics/login_logo_glpi.png" alt="GLPI"></h1>
    <form action="/front/login.php" method="post"></form>
    <a id="forget" href="front/lostpassword.php?lostpassword=1">Lost password</a>
  </body>
  </html>
HTML

TITLE_ONLY = "<!DOCTYPE html><html><head><title>GLPI - Authentication</title></head><body>GLPI.</body></html>"
REVERSED_TITLE = '<!DOCTYPE html><html><head><title>Authentication - GLPI</title><meta property="glpi:csrf_token" content="x"></head><body></body></html>'
META_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Authentication</title>
  <meta property="glpi:csrf_token" content="0123456789abcdef">
  </head><body></body></html>
HTML
OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Authentication - Other</title>
  <meta property="other:csrf_token" content="0123456789abcdef">
  </head><body></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_glpi_check.rb <plugins directory>"
load File.join(plugins_directory, "glpi.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real GLPI landing" => [LANDING, true],
  "legacy GLPI 9.5 landing" => [LEGACY_95_LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "reversed title with csrf meta" => [REVERSED_TITLE, false],
  "csrf meta without the exact title" => [META_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_glpi_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
