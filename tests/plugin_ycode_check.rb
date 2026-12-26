# Behavioral check for the Ycode plugin's landing markers.
#
# Usage: ruby plugin_ycode_check.rb <plugins directory>
# Exits 1 if a genuine Ycode landing does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_1422 = <<~HTML
  <!DOCTYPE html>
  <!-- Made in Ycode · ycode.com -->
  <html lang="en" dir="ltr"><head><meta charSet="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Ycode</title><meta name="description" content="Built with Ycode"/>
  <meta name="generator" content="Ycode"/></head>
  <body><h1>Welcome to Ycode</h1></body></html>
HTML

REAL_PUBLISHED_SITE = <<~HTML
  <!DOCTYPE html>
  <!-- Made in Ycode · ycode.com -->
  <html><head><title>Acme</title>
  <meta name="description" content="Built with Ycode"/>
  <meta name="generator" content="Ycode"/></head><body>Acme</body></html>
HTML

GENERATOR_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta content='Ycode 1.43.0' name="generator"></head><body>Acme</body></html>
HTML

GENERATOR_MULTILINE = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <meta
    name="generator"
    content="Ycode" /></head><body>Acme</body></html>
HTML

COMMENT_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Example</title></head>
  <body><!-- Made in Ycode · ycode.com --><p>demo</p></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Ycode</title></head>
  <body><h1>Ycode reviews</h1><p>An article about Ycode.</p></body></html>
HTML

ESCAPED_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Ycode documentation</title></head>
  <body><pre>&lt;meta name="generator" content="Ycode"/&gt;</pre></body></html>
HTML

OTHER_GENERATOR = <<~HTML
  <!doctype html><html><head><title>My Blog</title>
  <meta name="generator" content="WordPress 6.9"/></head><body>hello</body></html>
HTML

BARE_WORD = <<~HTML
  <!doctype html><html><head><title>News</title></head>
  <body><p>Ycode raised a funding round today.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_ycode_check.rb <plugins directory>"
load File.join(plugins_directory, "ycode.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Ycode" unless plugin.name == "Ycode"
abort "expected website https://ycode.com" unless plugin.website == "https://ycode.com"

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

# Expected version is nil: the landing carries no release, so version
# extraction is a recorded gap.
cases = {
  "real 1.42.2 landing" => [REAL_1422, true, nil],
  "published Ycode site" => [REAL_PUBLISHED_SITE, true, nil],
  "generator meta only with version suffix" => [GENERATOR_ONLY, true, nil],
  "multiline generator meta" => [GENERATOR_MULTILINE, true, nil],
  "Made in Ycode comment only" => [COMMENT_ONLY, true, nil],
  "title-only page" => [TITLE_ONLY, false, nil],
  "escaped code sample" => [ESCAPED_CODE_SAMPLE, false, nil],
  "other product generator" => [OTHER_GENERATOR, false, nil],
  "bare product word" => [BARE_WORD, false, nil],
}

failures = cases.filter_map do |name, (body, expected, _version)|
  actual = page_matched?(plugin, body)
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_ycode_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Ycode", "ycode.rb", cases, plugins_directory)
end
