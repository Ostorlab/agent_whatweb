# Behavioral check for the Magic dashboard plugin's product-specific markers.
#
# Usage: ruby plugin_magic_check.rb <plugins directory>
# Exits 1 if a genuine Magic landing does not match or a lookalike matches.
# When WHATWEB_BINARY is set, the fixtures are also run through the real
# WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "magic")

VULNERABLE_LANDING = File.read(File.join(FIXTURES, "dashboard-23.5.18.html"))
FIXED_LANDING = File.read(File.join(FIXTURES, "dashboard-24.5.19.html"))
TITLE_ONLY = File.read(File.join(FIXTURES, "title-only.html"))
ROOT_ONLY = File.read(File.join(FIXTURES, "root-only.html"))
PROSE = File.read(File.join(FIXTURES, "prose.html"))
EMPTY = ""

plugins_directory = ARGV[0] or abort "usage: ruby plugin_magic_check.rb <plugins directory>"
load File.join(plugins_directory, "magic.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Magic" unless plugin.name == "Magic"
abort "expected website https://github.com/polterguy/magic" unless plugin.website == "https://github.com/polterguy/magic"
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
  "Magic 23.5.18 dashboard landing" => [VULNERABLE_LANDING, true, HTML_TYPE],
  "Magic 24.5.19 dashboard landing" => [FIXED_LANDING, true, HTML_TYPE],
  "title-only lookalike" => [TITLE_ONLY, false, HTML_TYPE],
  "SPA root-only lookalike" => [ROOT_ONLY, false, HTML_TYPE],
  "prose page mentioning Magic Dashboard" => [PROSE, false, HTML_TYPE],
  "empty body" => [EMPTY, false, TEXT_PLAIN],
}

failures = cases.filter_map do |name, (body, expected, _content_type)|
  actual = page_matched?(plugin, body)
  "#{name}: expected product #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_magic_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected, content_type)|
    [name, [body, expected, nil, 200, content_type]]
  end
  check_whatweb_runtime("Magic", "magic.rb", runtime_cases, plugins_directory)
end
