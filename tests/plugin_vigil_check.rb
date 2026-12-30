# Behavioral check for the Vigil plugin's landing match and release.
#
# Usage: ruby plugin_vigil_check.rb <plugins directory>
# Exits 1 if a real Vigil status page does not match, a lookalike matches, or
# the release is not read. When WHATWEB_BINARY is set, the fixtures are also
# run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0]
fixtures_directory = File.join(__dir__, "fixtures", "vigil")
load File.join(plugins_directory, "vigil.rb")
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
failures << "plugin name is not Vigil" unless plugin.name == "Vigil"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/valeriansaliou/vigil"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if matches.empty?
failures << "a match has no regexp" if matches.any? { |_, compiled| compiled.nil? }

real_1291 = File.read(File.join(fixtures_directory, "landing-1.29.1.html"))
real_1292 = File.read(File.join(fixtures_directory, "landing-1.29.2.html"))
generic_status = <<~HTML
  <!doctype html><html><head><title>Uptime</title></head>
  <body><p>All systems operational</p></body></html>
HTML
documentation_page = <<~HTML
  <!doctype html><html><head><title>Vigil documentation</title>
  <link rel="stylesheet" href="/assets/stylesheets/docs.css" /></head>
  <body><p>See <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p></body></html>
HTML
no_release = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <link rel="stylesheet" href="/assets/stylesheets/index.css" /></head>
  <body><p>This status page is powered by
  <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p></body></html>
HTML
other_asset_host = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <link rel="stylesheet" href="/static/stylesheets/common.css?v=1.29.1" /></head>
  <body><p>This status page is powered by
  <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p></body></html>
HTML
script_release = <<~HTML
  <!doctype html><html><head><title>Status</title></head>
  <body><p>This status page is powered by
  <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p>
  <script src="/assets/javascripts/index.js?v=1.30.0"></script></body></html>
HTML
script_no_release = <<~HTML
  <!doctype html><html><head><title>Status</title></head>
  <body><p>This status page is powered by
  <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p>
  <script src="/assets/javascripts/index.js"></script></body></html>
HTML
generic_footer_markers = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <link rel="stylesheet" href="/assets/stylesheets/index.css" /></head>
  <body><p>Powered by MkDocs. See
  <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p></body></html>
HTML

# name => [body, expected product match, expected version].
product_cases = {
  "real 1.29.1 landing" => [real_1291, true, "1.29.1"],
  "real 1.29.2 landing" => [real_1292, true, "1.29.2"],
  "generic status page" => [generic_status, false, nil],
  "documentation page mentioning the project" => [documentation_page, false, nil],
  "product footer without a release" => [no_release, true, nil],
  "product footer with a different asset host" => [other_asset_host, false, nil],
  "release carried on the script tag" => [script_release, true, "1.30.0"],
  "script asset without a release" => [script_no_release, true, nil],
  "generic footer markers without the shipped footer anchor" => [generic_footer_markers, false, nil],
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

abort failures.join("\n") unless failures.empty?
puts "vigil: all #{product_cases.length} landing cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = product_cases.to_h do |name, (body, expected_product, expected_version)|
    [name, [body, expected_product, expected_version, 200]]
  end
  check_whatweb_runtime("Vigil", "vigil.rb", runtime_cases, plugins_directory)
end
