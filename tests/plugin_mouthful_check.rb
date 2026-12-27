# Behavioral check for the Mouthful plugin's landing-page marker.
#
# Usage: ruby plugin_mouthful_check.rb <plugins directory>
# Exits 1 if a genuine Mouthful admin page does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_PAGE = <<~HTML
  <!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>admin</title>
  <link rel="manifest" href="/manifest.json"></head><body><div id="app">
  <header class="header__3QGkI"><h1>Mouthful Admin Panel</h1></header>
  <div class="mouthful_container__1eO2q"><div class="mouthful_login__fadGC">No comments yet!</div></div>
  </div></body></html>
HTML

WHITESPACE_PAGE = <<~HTML
  <html><body><h1 class="title">
    Mouthful
    Admin
    Panel
  </h1></body></html>
HTML

TITLE_ONLY = <<~HTML
  <html><head><title>admin</title></head><body><div id="app"></div></body></html>
HTML

CLIENT_WIDGET = <<~HTML
  <html><body><div id="mouthful-comments" data-url="https://example.test"></div>
  <script src="/client.js"></script></body></html>
HTML

GENERIC_ADMIN = <<~HTML
  <html><head><title>admin</title></head><body><h1>Admin Panel</h1><form>Sign in</form></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <html><head><title>Comments</title></head><body><h1>Mouthful Comments Widget</h1></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_mouthful_check.rb <plugins directory>"
load File.join(plugins_directory, "mouthful.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Mouthful" unless plugin.name == "Mouthful"
abort "expected website https://github.com/vkuznecovas/mouthful" unless plugin.website == "https://github.com/vkuznecovas/mouthful"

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
  "real Mouthful admin page" => [REAL_PAGE, true],
  "reordered whitespace in the heading" => [WHITESPACE_PAGE, true],
  "title-only admin page" => [TITLE_ONLY, false],
  "client widget embed" => [CLIENT_WIDGET, false],
  "generic admin panel" => [GENERIC_ADMIN, false],
  "other Mouthful-named product" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (page, expected)|
  actual = page_matched?(plugin, page)
  "#{name}: expected match=#{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_mouthful_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Mouthful", "mouthful.rb", cases, plugins_directory)
end
