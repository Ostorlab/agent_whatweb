# Behavioral check for the MikoPBX plugin's login-page match and release.
#
# Usage: ruby plugin_mikopbx_check.rb <plugins directory>
# Exits 1 if a real MikoPBX administration login page does not match, a
# lookalike matches, or the release is not read. When WHATWEB_BINARY is set,
# the fixtures are also run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0]
fixtures_directory = File.join(__dir__, "fixtures", "mikopbx")
load File.join(plugins_directory, "mikopbx.rb")
plugin = Plugin.plugins.fetch(0)

# WhatWeb's PluginSupport.precompile_regular_expressions builds
# :regexp_compiled from :regexp, then overwrites it with a Regexp :version.
# ScanContext#make_matches scans the body with that one compiled regexp and
# takes the first capture group as the version.
matches = plugin.matches.map do |match|
  compiled = match[:version].is_a?(Regexp) ? match[:version] : match[:regexp]
  [match, compiled]
end

failures = []
failures << "plugin name is not MikoPBX" unless plugin.name == "MikoPBX"
failures << "plugin website is wrong" unless plugin.website == "https://www.mikopbx.com/"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if matches.empty?
failures << "a match has no regexp" if matches.any? { |_, compiled| compiled.nil? }

real_111 = File.read(File.join(fixtures_directory, "login-2026.11.1.html"))
real_1229 = File.read(File.join(fixtures_directory, "login-2026.12.29.html"))
error_page = <<~HTML
  <!DOCTYPE html>
  <html lang="en"><head><meta charset="utf-8"><title>500 Internal Server Error</title></head>
  <body><main><h1>500</h1><p>Internal Server Error</p></main></body></html>
HTML
generic_login = <<~HTML
  <html><head><title>Sign in</title><script>var globalPBXVersion = '2026.11.1';</script></head>
  <body><img src="/assets/logo.svg" id="login-logo"/></body></html>
HTML
docs_page = <<~HTML
  <html><head><title>Documentation</title></head><body>
  <p>Place logo-mikopbx.svg in /admin-cabinet/assets/img/.</p>
  <p>var globalPBXVersion = '2026.11.1';</p></body></html>
HTML
id_before_src = <<~HTML
  <html><head><script>var globalPBXVersion = '2026.6.34';</script></head><body>
  <img id="login-logo" class="ui image" src="/admin-cabinet/assets/img/logo-mikopbx.svg"/></body></html>
HTML
no_version = <<~HTML
  <html><head><title>MikoPBX|Authorization</title></head><body>
  <img class="ui image" src="/admin-cabinet/assets/img/logo-mikopbx.svg" id="login-logo"/></body></html>
HTML

# name => [body, expected product match, expected version].
product_cases = {
  "real 2026.11.1 login" => [real_111, true, "2026.11.1"],
  "real 2026.12.29 login" => [real_1229, true, "2026.12.29"],
  "500 error page" => [error_page, false, nil],
  "generic login with another logo" => [generic_login, false, nil],
  "documentation page mentioning the logo" => [docs_page, false, nil],
  "id before src login" => [id_before_src, true, "2026.6.34"],
  "login without a release" => [no_version, true, nil],
}

product_cases.each do |name, (body, expected_product, expected_version)|
  fired = matches.any? { |_, compiled| body.match?(compiled) }
  failures << "#{name}: expected product #{expected_product}, got #{fired}" if fired != expected_product
  version_match = matches.find do |match, compiled|
    match[:version].is_a?(Regexp) && body.match?(compiled)
  end
  actual_version = nil
  if version_match
    found = body.match(version_match[1])
    actual_version = found && found[1]
  end
  failures << "#{name}: expected version #{expected_version.inspect}, got #{actual_version.inspect}" if actual_version != expected_version
end

require "tempfile"

Tempfile.create(["mikopbx_misspelled", ".rb"]) do |broken_plugin|
  broken_plugin.write(<<~RUBY)
    Plugin.define do
      name "Broken"
      websit "https://example.test"
    end
  RUBY
  broken_plugin.flush
  begin
    load broken_plugin.path
    failures << "misspelled DSL attribute in a plugin was accepted"
  rescue NoMethodError
    # expected: loading a plugin with an unknown DSL attribute fails
  end
end

abort failures.join("\n") unless failures.empty?
puts "mikopbx: all #{product_cases.length} login cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = product_cases.to_h do |name, (body, expected_product, expected_version)|
    [name, [body, expected_product, expected_version, 200]]
  end
  check_whatweb_runtime("MikoPBX", "mikopbx.rb", runtime_cases, plugins_directory)
end
