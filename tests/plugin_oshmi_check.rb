# Behavioral check for the OSHMI plugin's landing-page markers.
#
# Usage: ruby plugin_oshmi_check.rb <plugins directory>
# Exits 1 if a genuine OSHMI landing does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_PAGE = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="utf-8">
    <title>OSHMI</title>
    <meta name="description" content="OSHMI - Open Substation HMI">
    <meta name="author" content="Ricardo Olsen">
  </head>
  <body><h1>OSHMI</h1></body>
  </html>
HTML

REORDERED_PAGE = <<~HTML
  <html><head>
    <meta name="description" content="OSHMI - Open Substation HMI">
    <meta charset="utf-8">
    <title>OSHMI</title>
  </head><body>Open Substation HMI</body></html>
HTML

WHITESPACE_PAGE = <<~HTML
  <html><head><title>
  OSHMI
  </title><meta name="description" content="OSHMI  -  Open Substation HMI"></head></html>
HTML


REVERSED_META_ATTRIBUTES = <<~HTML
  <html><head>
    <title>OSHMI</title>
    <meta content="OSHMI - Open Substation HMI" name="description">
  </head><body>Open Substation HMI</body></html>
HTML

LONG_HEAD = "<html><head><title>OSHMI</title>#{'<!-- filler -->' * 200}<meta name=\"description\" content=\"OSHMI - Open Substation HMI\"></head><body>Open Substation HMI</body></html>"

TITLE_ONLY = <<~HTML
  <html><head><title>OSHMI</title></head><body>Dashboard</body></html>
HTML

DESCRIPTION_ONLY = <<~HTML
  <html><head><meta name="description" content="OSHMI - Open Substation HMI"></head><body>Dashboard</body></html>
HTML

OTHER_HMI = <<~HTML
  <html><head><title>OSHMI Dashboard</title>
  <meta name="description" content="A generic HMI dashboard"></head><body>SCADA</body></html>
HTML

TEXT_ONLY = <<~HTML
  <html><head><title>SCADA documentation</title></head>
  <body><p>Open Substation HMI (OSHMI) is a SCADA project.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_oshmi_check.rb <plugins directory>"
load File.join(plugins_directory, "oshmi.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name OSHMI" unless plugin.name == "OSHMI"
abort "expected website https://github.com/riclolsen/OSHMI" unless plugin.website == "https://github.com/riclolsen/OSHMI"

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

cases = {
  "real OSHMI landing" => [REAL_PAGE, true],
  "description before title" => [REORDERED_PAGE, true],
  "whitespace in the markers" => [WHITESPACE_PAGE, true],
  "reversed meta attribute order" => [REVERSED_META_ATTRIBUTES, true],
  "long head between markers" => [LONG_HEAD, true],
  "title-only page" => [TITLE_ONLY, false],
  "description-only page" => [DESCRIPTION_ONLY, false],
  "other HMI with an OSHMI-looking title" => [OTHER_HMI, false],
  "prose mentioning OSHMI" => [TEXT_ONLY, false],
}

failures = cases.filter_map do |name, (page, expected)|
  actual = page_matched?(plugin, page)
  "#{name}: expected match=#{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_oshmi_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("OSHMI", "oshmi.rb", cases, plugins_directory)
end
