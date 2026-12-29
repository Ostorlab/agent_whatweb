# Behavioral check for the TranslateBooksWithLLMs landing markers.
#
# Usage: ruby plugin_translatebooks_check.rb <plugins directory>
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_181 = <<~HTML
  <!DOCTYPE html>
  <html lang="en" class="light" data-layout="flat">
  <head>
      <meta charset="UTF-8">
      <title>Translate Books with LLMs</title>
      <link rel="icon" type="image/png" href="/static/TBL-Logo-alpha.png">
      <script>
          window.__INITIAL_LOCALE__ = "en";
          window.__APP_VERSION__    = "1.8.1";
          window.__API_TOKEN__ = "test-session-token";
      </script>
  </head>
  <body><div id="app"></div></body>
  </html>
HTML

REAL_FIXED = REAL_181.sub("1.8.1", "1.8.3")

SINGLE_QUOTED_VERSION = REAL_181.sub(
  'window.__APP_VERSION__    = "1.8.1";',
  "window.__APP_VERSION__ = '1.8.1';"
)

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Translate Books with LLMs</title></head>
  <body><p>A blog post about translating books with LLMs.</p></body></html>
HTML

LOGO_ONLY = <<~HTML
  <!doctype html><html><head><title>Acme</title>
  <link rel="icon" href="/static/TBL-Logo-alpha.png"></head><body>Acme</body></html>
HTML

VERSION_BEFORE = REAL_181.sub(
  'window.__APP_VERSION__    = "1.8.1";', ""
).sub(
  "<title>Translate Books with LLMs</title>",
  "<script>window.__APP_VERSION__ = \"1.8.1\";</script>\n    <title>Translate Books with LLMs</title>"
)

VERSION_BETWEEN_TITLE_AND_LOGO = <<~HTML
  <!doctype html><html><head><title>Translate Books with LLMs</title>
  <script>window.__APP_VERSION__ = "1.8.1";</script>
  <link rel="icon" type="image/png" href="/static/TBL-Logo-alpha.png"></head>
  <body><div id="app"></div></body></html>
HTML

VERSION_BETWEEN_LOGO_AND_TITLE = <<~HTML
  <!doctype html><html><head>
  <link rel="icon" type="image/png" href="/static/TBL-Logo-alpha.png">
  <script>window.__APP_VERSION__ = "1.8.1";</script>
  <title>Translate Books with LLMs</title></head>
  <body><div id="app"></div></body></html>
HTML

NO_VERSION = <<~HTML
  <!doctype html><html><head><title>Translate Books with LLMs</title>
  <link rel="icon" type="image/png" href="/static/TBL-Logo-alpha.png"></head>
  <body><div id="app"></div></body></html>
HTML

PRODUCTION_SIZED = REAL_181.sub(
  "<head>",
  "<head>\n    <script>const bundle = \"#{'x' * 170_000}\";</script>"
)

LARGE_NON_MATCHING = <<~HTML
  <!doctype html><html><head><title>Translate Books with LLMs</title>
  <script>const bundle = "#{'x' * 170_000}";</script>
  <link rel="icon" type="image/png" href="/static/TBL-Logo-alpha.png"></head>
  <body><div id="app"></div></body></html>
HTML

VERSION_ONLY = <<~HTML
  <!doctype html><html><head><title>Dashboard</title>
  <script>window.__APP_VERSION__ = "1.8.1";</script></head><body>Dashboard</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html><html><head><title>Book Translator</title>
  <link rel="icon" href="/static/logo.png"></head>
  <script>window.__APP_VERSION__ = "1.0.0";</script><body>Book Translator</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_translatebooks_check.rb <plugins directory>"
load File.join(plugins_directory, "translatebooks.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name TranslateBooksWithLLMs" unless plugin.name == "TranslateBooksWithLLMs"
abort "expected project website" unless plugin.website == "https://github.com/hydropix/TranslateBooksWithLLMs"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.match?(match[:version]) if match[:version].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def version_of(plugin, page)
  plugin.matches.each do |match|
    regexp = match[:version]
    next unless regexp.is_a?(Regexp)

    found = page.match(regexp)
    return found[1] if found && found[1]
  end
  nil
end

cases = {
  "real 1.8.1 landing" => [REAL_181, true, "1.8.1"],
  "real 1.8.3 landing" => [REAL_FIXED, true, "1.8.3"],
  "single-quoted release handoff" => [SINGLE_QUOTED_VERSION, true, "1.8.1"],
  "release before the markers" => [VERSION_BEFORE, true, "1.8.1"],
  "release between title and logo" => [VERSION_BETWEEN_TITLE_AND_LOGO, true, "1.8.1"],
  "release between logo and title" => [VERSION_BETWEEN_LOGO_AND_TITLE, true, "1.8.1"],
  "landing without a release" => [NO_VERSION, true, nil],
  "production-sized landing with inline bundle" => [PRODUCTION_SIZED, true, "1.8.1"],
  "production-sized non-matching landing" => [LARGE_NON_MATCHING, false, nil],
  "title only" => [TITLE_ONLY, false, nil],
  "logo only" => [LOGO_ONLY, false, nil],
  "version only" => [VERSION_ONLY, false, nil],
  "other book translator" => [OTHER_PRODUCT, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = page_matched?(plugin, body)
  actual_version = actual ? version_of(plugin, body) : nil
  next "#{name}: expected #{expected}/#{expected_version.inspect}, got #{actual}/#{actual_version.inspect}" if actual != expected
  next "#{name}: expected version #{expected_version.inspect}, got #{actual_version.inspect}" if actual_version != expected_version

  nil
end

if failures.empty?
  puts "plugin_translatebooks_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("TranslateBooksWithLLMs", "translatebooks.rb", cases, plugins_directory)
end
