# Behavioral check for the Webmin plugin's product-specific markers.
#
# Usage: ruby plugin_webmin_check.rb <plugins directory>
# Exits 1 if a genuine Webmin landing does not match or a lookalike matches.

require_relative "whatweb_plugin_stub"

PRODUCT_PAM = <<~HTML
  <!DOCTYPE html><html><head><title>Login to Webmin</title></head>
  <body><form action='/pam_login.cgi' method='post'>
  <input type='hidden' name='cid' value='abc'><p>Password</p>
  <input name='answer' type='password'></form></body></html>
HTML

PRODUCT_SESSION = <<~HTML
  <!DOCTYPE html><html><head><title>Login to Webmin</title></head>
  <body><form action='session_login.cgi' method='post'>
  <input name='user'><input name='pass' type='password'></form></body></html>
HTML

PRODUCT_FORM_FIRST = <<~HTML
  <!DOCTYPE html><html><body>
  <form action='/pam_login.cgi' method='post'><input name='answer'></form>
  <h1>Login to Webmin</h1>
  </body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Login to Webmin</title></head>
  <body><h1>Documentation</h1><p>Webmin is a Unix administration tool.</p></body></html>
HTML

FORM_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Acme Console</title></head>
  <body><form action='session_login.cgi' method='post'></form></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!DOCTYPE html><html><head><title>Acme Admin</title></head>
  <body><form action='/login'></form></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_webmin_check.rb <plugins directory>"
load File.join(plugins_directory, "webmin.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Webmin" unless plugin.name == "Webmin"
abort "expected website https://github.com/webmin/webmin" unless plugin.website == "https://github.com/webmin/webmin"

match = plugin.matches.fetch(0)
abort "expected :search => body" unless match[:search] == "body"
regexp = Regexp.new(match[:regexp])

cases = {
  "Webmin PAM login page" => [PRODUCT_PAM, true],
  "Webmin password login page" => [PRODUCT_SESSION, true],
  "Webmin form before heading" => [PRODUCT_FORM_FIRST, true],
  "title-only page" => [TITLE_ONLY, false],
  "form-action-only page" => [FORM_ONLY, false],
  "other product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.match(regexp).nil?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

# A page that repeats one marker without the other must not walk the bounded
# window for every occurrence. The large repeated-title and repeated-action
# bodies stay below the repository's 1 s regex budget.
large_bodies = {
  "large repeated title" => "<p>Login to Webmin</p>" * 4_000,
  "large repeated form action" => "<form action='/session_login.cgi'>" * 3_000,
}
large_bodies.each do |name, body|
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  actual = !body.match(regexp).nil?
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  failures << "#{name}: expected false, got #{actual}" if actual
  failures << "#{name}: slower than 1s (#{elapsed.round(3)}s)" if elapsed >= 1.0
end

if failures.empty?
  puts "plugin_webmin_check: all #{cases.length + large_bodies.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Webmin", "webmin.rb", cases, plugins_directory)
end
