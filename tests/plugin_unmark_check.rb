# Behavioral check for the Unmark plugin's landing-page and release match.
#
# Usage: ruby plugin_unmark_check.rb <plugins directory>
# Exits 1 if a genuine Unmark landing page does not match, or a lookalike
# matches. When WHATWEB_BINARY is set, the body fixtures are also run through
# the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_unmark_check.rb <plugins directory>"
load File.join(plugins_directory, "unmark.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }
version_match = plugin.matches.find { |candidate| candidate[:version] }

failures = []
failures << "plugin name is not Unmark" unless plugin.name == "Unmark"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/cdevroe/unmark"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if match.nil?
failures << "no version match" if version_match.nil?
regexp = match && match[:regexp]
version_regexp = version_match && version_match[:version]
failures << "no regexp" if regexp.nil?
failures << "no version regexp" if version_regexp.nil?

real_2026_1 = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
      <meta charset="utf-8">
      <title>Unmark - The to do app for bookmarks.</title>
      <link rel="stylesheet" href="/assets/css/unmark.css?v=2026.1" />
      <link rel="stylesheet" href="/assets/css/unmark_welcome.css?v=2026.1" />
  </head>
  <body class="unmark-solo" id="unmark-login"></body>
  </html>
HTML

real_2026_2 =
  '<!doctype html><html><head><title>Unmark - The to do app for bookmarks.</title>' \
  '<link rel="stylesheet" href="/assets/css/unmark.css?v=2026.2" /></head>' \
  '<body class="unmark-solo" id="unmark-login"></body></html>'

en_dash_title =
  '<html><head><title>Unmark – The to do app for bookmarks.</title>' \
  '<link rel="stylesheet" href="/assets/css/unmark.css?v=2024.3" /></head></html>'

no_version =
  '<html><head><title>Unmark - The to do app for bookmarks.</title></head><body></body></html>'

other_product =
  '<html><head><title>Bookmark Manager - The to do app for bookmarks.</title>' \
  '<link rel="stylesheet" href="/assets/css/site.css?v=2026.1" /></head></html>'

docs_page =
  '<html><head><title>Unmark Documentation</title></head>' \
  '<body><p>Unmark - The to do app for bookmarks. Read the docs.</p></body></html>'

prose_only =
  '<html><body><p>The Unmark - The to do app for bookmarks. page is at /assets/css/unmark.css?v=2026.1.</p></body></html>'

cases = {
  "real 2026.1 landing" => [true, real_2026_1],
  "real 2026.2 landing" => [true, real_2026_2],
  "en dash title" => [true, en_dash_title],
  "title without a release" => [true, no_version],
  "other bookmark manager" => [false, other_product],
  "Unmark documentation title" => [false, docs_page],
  "product name in prose only" => [false, prose_only],
}

if regexp
  cases.each do |name, (expected, body)|
    actual = body.match?(regexp)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

version_cases = {
  "2026.1 release" => [real_2026_1, "2026.1"],
  "2026.2 release" => [real_2026_2, "2026.2"],
  "no release" => [no_version, nil],
  "other bookmark manager" => [other_product, nil],
}
if version_regexp
  version_cases.each do |name, (body, expected)|
    captured = body[version_regexp, 1]
    failures << "#{name}: expected version #{expected.inspect}, got #{captured.inspect}" if captured != expected
  end
end

abort failures.join("\n") unless failures.empty?
puts "unmark: all #{cases.length} landing cases and #{version_cases.length} version cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = {
    "real 2026.1 landing" => [real_2026_1, true, "2026.1", 200],
    "real 2026.2 landing" => [real_2026_2, true, "2026.2", 200],
    "title without a release" => [no_version, true, nil, 200],
    "other bookmark manager" => [other_product, false, nil, 200],
    "Unmark documentation title" => [docs_page, false, nil, 200],
    "product name in prose only" => [prose_only, false, nil, 200],
  }
  check_whatweb_runtime("Unmark", "unmark.rb", runtime_cases, plugins_directory)
end
