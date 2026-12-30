# Behavioral check for the Youtube-dl-REST plugin's landing match.
#
# Usage: ruby plugin_youtube_dl_rest_check.rb <plugins directory>
# Exits 1 if a genuine Youtube-dl-REST landing does not match or a lookalike
# matches. When WHATWEB_BINARY is set, the fixtures are also run through the
# real WhatWeb runtime.
#
# landing-real.html is the product's shipped static/index.html at the
# CVE-2026-162577 suffix commit 77078080; the fix restores a server-side
# validation and does not change the landing, so the same page is used for the
# vulnerable and fixed builds.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "youtube_dl_rest")

REAL_LANDING = File.read(File.join(FIXTURES, "landing-real.html"), encoding: "UTF-8")
GENERIC = File.read(File.join(FIXTURES, "lookalike-generic.html"), encoding: "UTF-8")
INVIDIOUS = File.read(File.join(FIXTURES, "lookalike-invidious.html"), encoding: "UTF-8")
BUNDLE_ONLY = File.read(File.join(FIXTURES, "lookalike-bundle-only.html"), encoding: "UTF-8")
LINK_ONLY = File.read(File.join(FIXTURES, "lookalike-link-only.html"), encoding: "UTF-8")

plugins_directory = ARGV[0] or abort "usage: ruby plugin_youtube_dl_rest_check.rb <plugins directory>"
load File.join(plugins_directory, "youtube_dl_rest.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Youtube-dl-REST" unless plugin.name == "Youtube-dl-REST"
abort "expected website https://github.com/develon2015/Youtube-dl-REST" unless plugin.website == "https://github.com/develon2015/Youtube-dl-REST"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]
    next false unless match[:version].nil?

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

cases = {
  "real vulnerable landing" => [REAL_LANDING, true],
  "real fixed landing (unchanged page)" => [REAL_LANDING, true],
  "generic video downloader" => [GENERIC, false],
  "Invidious landing" => [INVIDIOUS, false],
  "bundle reference without the handler links" => [BUNDLE_ONLY, false],
  "handler links without the bundle" => [LINK_ONLY, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = page_matched?(plugin, body)
  "#{name}: expected product #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_youtube_dl_rest_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Youtube-dl-REST", "youtube_dl_rest.rb", cases.map { |name, (body, expected)| [name, [body, expected, nil]] }.to_h, plugins_directory)
end
