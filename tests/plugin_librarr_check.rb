# Behavioral check for the Librarr landing fingerprint.
#
# Usage: ruby plugin_librarr_check.rb <plugins directory>
# Exits 1 if the real vulnerable/fixed landings do not match, a partial or
# prose page matches, or the plugin extracts a version. When WHATWEB_BINARY is
# set, the fixtures are also run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "librarr")

VULNERABLE_LANDING = File.read(File.join(FIXTURES, "landing-1.4.0.html"))
FIXED_LANDING = File.read(File.join(FIXTURES, "landing-1.4.1.html"))
TITLE_ONLY = File.read(File.join(FIXTURES, "title-only.html"))
ASSET_AND_ROOT_ONLY = File.read(File.join(FIXTURES, "asset-and-root-only.html"))
TITLE_AND_ASSET_ONLY = File.read(File.join(FIXTURES, "title-and-asset-only.html"))
TITLE_AND_ROOT_ONLY = File.read(File.join(FIXTURES, "title-and-root-only.html"))
PROSE = File.read(File.join(FIXTURES, "prose.html"))
EMPTY = ""

plugins_directory = ARGV[0] or abort "usage: ruby plugin_librarr_check.rb <plugins directory>"
load File.join(plugins_directory, "librarr.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Librarr" unless plugin.name == "Librarr"
abort "expected website https://github.com/JeremiahM37/librarr" unless plugin.website == "https://github.com/JeremiahM37/librarr"
abort "expected exactly one match" unless plugin.matches.length == 1
abort "expected no version matcher" if plugin.matches.any? { |match| match.key?(:version) }

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

TEXT_PLAIN = "text/plain; charset=utf-8"
HTML_TYPE = "text/html; charset=utf-8"

cases = {
  "real Librarr 1.4.0 landing" => [VULNERABLE_LANDING, true, HTML_TYPE],
  "real Librarr 1.4.1 landing" => [FIXED_LANDING, true, HTML_TYPE],
  "title-only lookalike" => [TITLE_ONLY, false, HTML_TYPE],
  "asset and root with non-Librarr title" => [ASSET_AND_ROOT_ONLY, false, HTML_TYPE],
  "title and asset without SPA root" => [TITLE_AND_ASSET_ONLY, false, HTML_TYPE],
  "title and SPA root without bundle" => [TITLE_AND_ROOT_ONLY, false, HTML_TYPE],
  "prose page mentioning Librarr" => [PROSE, false, HTML_TYPE],
  "empty body" => [EMPTY, false, TEXT_PLAIN],
}

failures = cases.filter_map do |name, (body, expected, _content_type)|
  actual = page_matched?(plugin, body)
  "#{name}: expected product #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_librarr_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected, content_type)|
    [name, [body, expected, nil, 200, content_type]]
  end
  check_whatweb_runtime("Librarr", "librarr.rb", runtime_cases, plugins_directory)
end
